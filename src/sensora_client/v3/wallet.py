"""A small wallet that pays for readings by itself, inside limits that its owner set.

It is a program of its own. The owner makes it, puts a little BSV in it and sets the limits. An AI agent or any other buyer
only gets a socket, where it can ask two things: "pay this sensor's quote" and "how much is left". There is no way to ask for
a payment to an address, for higher limits or for the key.

What it checks, whoever asks and whatever they say:
- It pays only what a sensor signed: the address comes from the owner's signature in the sensor's advert, never from a text.
- The price is the sensor's own price per reading, and with the network fee it is inside the limit for one purchase.
- With everything it signed in the last 24 hours, it is inside the limit for a day. A payment that a service says was turned
  down counts too, because the service may be wrong, and whoever has a signed payment can still send it.
- One quote gets one signed payment, ever. Asked again, or after a crash or a refusal, it sends that same payment again.
- A sensor's owner can't change without the signature of the owner it knew.

The limits hold only if the agent can't open this wallet's folder. Run the wallet as another user of the computer than the
agent; README.md says how. And they limit a loss, they don't rule one out: an agent that was fooled can still buy bad readings,
up to the limit. So put in no more than you would hand over in cash.
"""
import argparse
import json
import os
import random
import socket
import socketserver
import sqlite3
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from sensora_core import broadcast, documents, payments, selling
from sensora_core.broadcast import REFUSED, SENT, UNSURE
from sensora_core.documents import Refused, reads_strangers
from sensora_core.encoding import sha256
from sensora_core.keys import ORDER, Key, bsv_address

DAY = 86400
UNSPENT = "https://api.bitails.io/address/{}/unspent"
LIMITS = {"per_purchase": 0, "per_day": 0, "fee_per_kb": 100, "simulated": False, "owners": None}
MOST_FEE_PER_KB = 1000   # satoshis; a mistyped fee must not empty the wallet
SMALLEST_CHANGE = 20     # satoshis; less costs more to spend than it is worth, and goes to the miners
MOST_INPUTS = 200
MOST_NEW = 40            # transactions to look up at a time
MOST_LINES = 16          # buyers that can be connected at once
HOUR = 3600
LOOK_AGAIN = 60          # seconds between looks for new money and lost payments
MOST_ASKED = 400_000     # bytes in one request
INPUT, OUTPUT = 149, 34  # bytes of a signed input, and of an output to an address
LAST = b"\xff" * 4       # the sequence number of every input
_PREHASHED = ec.ECDSA(utils.Prehashed(hashes.SHA256()))


class OverLimit(Refused):
    """Over a limit that the owner set."""


class Busy(Refused):
    """Another program is using the wallet."""


# --- transactions -----------------------------------------------------------------

def _count(number: int) -> bytes:
    if number < 0xFD:
        return bytes([number])
    return b"\xfd" + number.to_bytes(2, "little") if number <= 0xFFFF else b"\xfe" + number.to_bytes(4, "little")


def _output(sats: int, script: bytes) -> bytes:
    return sats.to_bytes(8, "little") + _count(len(script)) + script


def _two(data: bytes) -> bytes:
    return sha256(sha256(data))


def _digest(coins: list[tuple[str, int, int]], index: int, mine: bytes, outs: bytes) -> bytes:
    """What BSV signs for one input: all inputs and outputs, and the value of the coin (SIGHASH_ALL | SIGHASH_FORKID = 0x41)."""
    places = [bytes.fromhex(txid)[::-1] + number.to_bytes(4, "little") for txid, number, _ in coins]
    return _two((1).to_bytes(4, "little") + _two(b"".join(places)) + _two(LAST * len(coins)) + places[index] + _count(len(mine)) + mine
                + coins[index][2].to_bytes(8, "little") + LAST + _two(outs) + bytes(4) + (0x41).to_bytes(4, "little"))


def sign(key: Key, coins: list[tuple[str, int, int]], outputs: list[tuple[int, bytes]]) -> bytes:
    """A signed transaction that spends `coins`, [(txid, output number, satoshis)], all of them of this key's address."""
    mine, outs = payments.pay_script(bsv_address(key.public)), b"".join(_output(*item) for item in outputs)
    raw = (1).to_bytes(4, "little") + _count(len(coins))
    for index, (txid, number, _) in enumerate(coins):
        r, s = utils.decode_dss_signature(key._private.sign(_digest(coins, index, mine, outs), _PREHASHED))
        signature = utils.encode_dss_signature(r, min(s, ORDER - s)) + b"\x41"
        unlock = _count(len(signature)) + signature + _count(33) + bytes.fromhex(key.public)
        raw += bytes.fromhex(txid)[::-1] + number.to_bytes(4, "little") + _count(len(unlock)) + unlock + LAST
    return raw + _count(len(outputs)) + outs + bytes(4)


def _id(raw: bytes) -> str:
    return _two(raw)[::-1].hex()


def _fee(inputs: int, outs: bytes, per_kb: int) -> int:
    return max(1, -(-(10 + 4 + inputs * INPUT + len(outs)) * per_kb // 1000))


def unspent(address: str) -> list[tuple[str, int, int]]:
    """[(txid, output number, satoshis)] that a service says belong to this address. The satoshis only say where to look
    first; what counts is read from the transactions."""
    asked = urllib.request.Request(UNSPENT.format(address), headers={"User-Agent": "sensora"})
    try:
        with urllib.request.urlopen(asked, timeout=15) as answer:
            found = json.loads(answer.read(30_000_000))
        return [(str(item["txid"]), int(item["vout"]), int(item["satoshis"])) for item in found["unspent"]]
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return []
        raise
    except (KeyError, TypeError, ValueError):
        raise OSError("the list of coins could not be read") from None


# --- the wallet -------------------------------------------------------------------

class Wallet:
    def __init__(self, folder: str | Path, pass_on=broadcast.pass_on, look_up=payments.look_up, unspent=unspent, clock=time.time):
        self.folder = Path(folder)
        for name in ("wallet.key", "wallet.db"):
            if not (self.folder / name).exists():  # without its list of payments it would pay again
                raise Refused(f"there is no {name} in {self.folder}")
        if os.name == "posix" and stat.S_IMODE(self.folder.stat().st_mode) & 0o077:
            raise Refused(f"other users can open {self.folder}; run: chmod 700 {self.folder}")
        self.key = Key.load_or_create(self.folder / "wallet.key")
        self.address = bsv_address(self.key.public)
        self.pass_on, self.look_up, self.unspent, self.clock = pass_on, look_up, unspent, clock
        self.lock, self.looked, self.skip = threading.RLock(), 0.0, {}
        self.db = self._database(self.folder)

    @staticmethod
    def _database(folder: Path) -> sqlite3.Connection:
        db = sqlite3.connect(folder / "wallet.db", check_same_thread=False, timeout=60, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA synchronous = EXTRA")  # a payment that was sent must still be known after a power cut
        db.executescript("""
            CREATE TABLE IF NOT EXISTS coins (txid TEXT NOT NULL, number INTEGER NOT NULL, satoshis INTEGER NOT NULL, spent_by TEXT,
                                              failed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (txid, number));
            CREATE TABLE IF NOT EXISTS payments (memo TEXT PRIMARY KEY, txid TEXT NOT NULL UNIQUE, raw TEXT NOT NULL, coins TEXT NOT NULL,
                                                 sensor TEXT NOT NULL, satoshis INTEGER NOT NULL, fee INTEGER NOT NULL,
                                                 time INTEGER NOT NULL, state TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS known (sensor TEXT PRIMARY KEY, owners TEXT NOT NULL);
        """)
        return db

    @classmethod
    def make(cls, folder: str | Path) -> str:
        """For the owner, once. Returns the address to put money in."""
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        if (folder / "wallet.key").exists():
            raise Refused(f"there is a wallet in {folder} already")
        os.chmod(folder, 0o700)
        cls.set_limits(folder)
        cls._database(folder).close()
        return bsv_address(Key.load_or_create(folder / "wallet.key").public)

    @classmethod
    def set_limits(cls, folder: str | Path, **changes) -> dict:
        """For the owner. A running wallet reads them again before every payment."""
        try:
            limits = {**cls.read_limits(folder), **changes}
        except Refused:  # there are none yet, or they are damaged: start from zero
            limits = {**LIMITS, **changes}
        cls._check_limits(limits)
        file = Path(folder) / "limits.json"
        part = file.with_suffix(".part")
        with open(part, "w") as out:
            json.dump(limits, out, indent=1)
            out.flush()
            os.fsync(out.fileno())
        os.replace(part, file)
        return limits

    @staticmethod
    def _check_limits(limits: dict) -> None:
        if not isinstance(limits, dict) or set(limits) != set(LIMITS) \
                or any(type(limits[name]) is not int or limits[name] < 0 for name in ("per_purchase", "per_day", "fee_per_kb")) \
                or not 1 <= limits["fee_per_kb"] <= MOST_FEE_PER_KB or type(limits["simulated"]) is not bool \
                or not (limits["owners"] is None or isinstance(limits["owners"], list) and all(isinstance(o, str) for o in limits["owners"])):
            raise Refused("the wallet's limits can't be read, so it pays nothing")

    @classmethod
    def read_limits(cls, folder: str | Path) -> dict:
        try:
            limits = json.loads((Path(folder) / "limits.json").read_text())
        except (OSError, ValueError, RecursionError):
            limits = None
        cls._check_limits(limits)
        return limits

    def limits(self) -> dict:
        return self.read_limits(self.folder)

    # --- what a buyer can ask --------------------------------------------------

    def status(self) -> dict:
        self.look()
        with self.lock:
            limits = self.limits()
            spent = self._spent(self._now())
            waiting = self.db.execute("SELECT COUNT(*) FROM payments WHERE state = ?", (UNSURE,)).fetchone()[0]
            return {"address": self.address, "balance": self._balance(limits), "per_purchase": limits["per_purchase"], "per_day": limits["per_day"],
                    "spent_24_hours": spent, "left_today": max(0, limits["per_day"] - spent), "not_confirmed_sent": waiting,
                    "simulated": limits["simulated"]}

    def pay(self, advert: dict, quote: dict) -> dict:
        """Pays a quote that a sensor signed, once. `advert` is the sensor's own signed advert."""
        memo = self._memo(quote)
        with self._alone():
            before = self.db.execute("SELECT * FROM payments WHERE memo = ?", (memo,)).fetchone()
            if before:
                return self._result(before, self._send(before))
            limits = self.limits()
            found, terms = self._check(advert, quote, limits)
            price = terms["price_sats"]
            outputs = [(price, payments.pay_script(terms["pay_to"])), (0, payments.memo_script(memo))]
            coins, fee, change = self._choose(price, outputs, limits)
            if price + fee > limits["per_purchase"]:
                raise OverLimit(f"{price} satoshis and a fee of {fee} are over the limit of {limits['per_purchase']} for one purchase")
            now = self._now()
            if self._spent(now) + price + fee > limits["per_day"]:
                raise OverLimit(f"{price} satoshis and a fee of {fee} would go over the limit of {limits['per_day']} for 24 hours")
            if change:
                outputs.append((change, payments.pay_script(self.address)))
            row = self._sign(memo, found["sensor_id"], coins, outputs, price, fee, now, found["owners"])
            return self._result(row, self._send(row))

    # --- inside ------------------------------------------------------------------

    @staticmethod
    @reads_strangers
    def _memo(quote: dict) -> str:
        return selling.memo(quote)

    @reads_strangers
    def _check(self, advert: dict, quote: dict, limits: dict) -> tuple[dict, dict]:
        """The sensor's advert and the quote's terms, if this is a quote to pay. The limits come after this."""
        now, sensor = int(self.clock()), documents.check_owners(advert["owners"])["sensor_id"]
        row = self.db.execute("SELECT owners FROM known WHERE sensor = ?", (sensor,)).fetchone()
        found = documents.check_advert(advert, now, known=json.loads(row["owners"]) if row else None)
        if limits["owners"] is not None and found["owner"]["wallet_key"] not in limits["owners"]:
            raise Refused("this sensor's owner is not on the wallet's list")
        if not limits["simulated"] and any(service.get("simulated") is not False for service in found["services"]):
            raise Refused("this sensor's readings are made up")
        terms = documents._open(quote, "quote", "sensor_key")
        selling.check_quote(quote, found, terms, 2 ** 62, now)
        if terms["price_sats"] > limits["per_purchase"]:
            raise OverLimit(f"{terms['price_sats']} satoshis are over the limit of {limits['per_purchase']} for one purchase")
        return found, terms

    def _now(self) -> int:
        """Never earlier than the newest payment, so setting the clock back can't open the day again."""
        newest = self.db.execute("SELECT MAX(time) FROM payments").fetchone()[0] or 0
        return max(int(self.clock()), newest)

    def _spent(self, now: int) -> int:
        """All that was signed in the last 24 hours, with fees, whatever became of it."""
        return self.db.execute("SELECT COALESCE(SUM(satoshis + fee), 0) FROM payments WHERE time > ?", (now - DAY,)).fetchone()[0]

    @staticmethod
    def _dust(limits: dict) -> int:
        """A coin of this or less costs more to spend than it brings. Strangers can send any number of them."""
        return INPUT * limits["fee_per_kb"] // 1000

    def _free(self, limits: dict) -> list[tuple[str, int, int]]:
        """Coins to spend. The ones of a payment that was turned down come last, since something may be wrong with them."""
        return [tuple(row) for row in self.db.execute("SELECT txid, number, satoshis FROM coins WHERE spent_by IS NULL AND satoshis > ? "
                                                      "ORDER BY failed, satoshis DESC, txid, number", (self._dust(limits),))]

    def _balance(self, limits: dict) -> int:
        return sum(sats for _, _, sats in self._free(limits))

    def _choose(self, price: int, outputs: list, limits: dict) -> tuple[list, int, int]:
        """(coins, fee, change)"""
        outs = b"".join(_output(*item) for item in outputs)
        doubt = self.db.execute("SELECT 1 FROM coins WHERE spent_by IS NULL AND failed").fetchone()
        for look in (bool(doubt), True):  # ask for coins only when there is a reason to
            if look:
                self._settle()
            total, chosen = 0, self._free(limits)[:MOST_INPUTS]
            for count, (_, _, sats) in enumerate(chosen, 1):
                total += sats
                fee = _fee(count, outs, limits["fee_per_kb"])
                if total >= price + fee:
                    with_change = _fee(count, outs + bytes(OUTPUT), limits["fee_per_kb"])
                    change = total - price - with_change
                    return (chosen[:count], with_change, change) if change >= SMALLEST_CHANGE else (chosen[:count], total - price, 0)
        raise Refused(f"the wallet holds {self._balance(limits)} satoshis, which is not enough")

    def _sign(self, memo: str, sensor: str, coins: list, outputs: list, sats: int, fee: int, now: int, owners: list | None = None) -> sqlite3.Row:
        """Signs a payment and writes it down before anything is sent, so nothing that goes wrong later can hide it."""
        raw = sign(self.key, coins, outputs)
        txid = _id(raw)
        with self._written_together():
            self.db.execute("INSERT INTO payments VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (memo, txid, raw.hex(), json.dumps(coins), sensor, sats, fee, now, UNSURE))
            self._spend(txid, coins)
            if owners is not None:
                self.db.execute("INSERT OR REPLACE INTO known VALUES (?, ?)", (sensor, json.dumps(owners)))
        return self.db.execute("SELECT * FROM payments WHERE memo = ?", (memo,)).fetchone()

    def _spend(self, txid: str, coins: list) -> None:
        self.db.executemany("INSERT INTO coins (txid, number, satoshis, spent_by) VALUES (?, ?, ?, ?) "
                            "ON CONFLICT DO UPDATE SET spent_by = excluded.spent_by", [(*coin, txid) for coin in coins])

    def _send(self, row, again: bool = False) -> str:
        """Passes a signed payment on to the network, unless that is known to have worked. Returns how it stands."""
        if row["state"] == SENT and not again:
            return SENT
        raw, txid = bytes.fromhex(row["raw"]), row["txid"]
        try:
            state = self.pass_on(raw, txid)
        except Exception:  # it may be on its way
            state = UNSURE
        if state == UNSURE and row["state"] == SENT:
            return SENT
        with self._written_together():
            self.db.execute("UPDATE payments SET state = ? WHERE txid = ?", (state, txid))
            if state == SENT:
                self._spend(txid, json.loads(row["coins"]))
                for number, (sats, script) in enumerate(payments.outputs(raw)):
                    if script == payments.pay_script(self.address):  # the change; it can be spent at once
                        self.db.execute("INSERT OR IGNORE INTO coins (txid, number, satoshis) VALUES (?, ?, ?)", (txid, number, sats))
            elif state == REFUSED:
                self.db.execute("UPDATE coins SET spent_by = NULL, failed = failed + 1 WHERE spent_by = ?", (txid,))
                self.db.execute("DELETE FROM coins WHERE txid = ? AND spent_by IS NULL", (txid,))  # its change was never there
        return state

    @staticmethod
    def _result(row, state: str) -> dict:
        if state == REFUSED:
            raise Refused("the network turned the payment down; it still counts toward the day, in case it gets through after all")
        return {"txid": row["txid"], "satoshis": row["satoshis"], "fee": row["fee"], "state": state}

    # --- keeping up with the network ------------------------------------------------

    def look(self) -> None:
        """New money and lost payments, at most once a minute. A running wallet does this by itself."""
        with self.lock:
            if 0 <= self.clock() - self.looked < LOOK_AGAIN:
                return
            self.looked = self.clock()
            try:
                with self._alone(wait=0):
                    self._settle()
            except Busy:
                pass

    def _settle(self) -> bool:
        """Sends payments again that may not have arrived, and brings the coins up to date. False if the network can't be asked."""
        for row in self.db.execute("SELECT * FROM payments WHERE state = ? ORDER BY RANDOM() LIMIT 5", (UNSURE,)).fetchall():
            if self._send(row) == UNSURE:
                break  # the network is still out of reach
        try:
            there = {(str(txid), int(number)): int(sats) for txid, number, sats in self.unspent(self.address)}
        except Exception:
            return False  # what is here still counts; the next look may work
        kept = {(row["txid"], row["number"]): row for row in self.db.execute("SELECT * FROM coins")}
        stale = []
        for place, coin in kept.items():
            if coin["spent_by"] is None and coin["failed"] and place not in there:  # it was spent somewhere else, or never came
                self.db.execute("DELETE FROM coins WHERE txid = ? AND number = ?", place)
            elif coin["spent_by"] and place in there:
                stale += self.db.execute("SELECT * FROM payments WHERE txid = ? AND state = ? AND time < ?",
                                         (coin["spent_by"], SENT, self._now() - HOUR)).fetchall()
        if stale:  # paid an hour ago and the coin is still there: that payment was lost, or never sent
            self._send(random.choice(stale), again=True)
        self._take_in({place: sats for place, sats in there.items() if place not in kept})
        return True

    def _take_in(self, new: dict[tuple[str, int], int]) -> None:
        """Coins that came in. The amount is read from the transaction itself, whose id proves it."""
        mine, now, seen = payments.pay_script(self.address), self.clock(), {}
        try:
            least = self._dust(self.limits())
        except Refused:
            least = self._dust(LIMITS)
        self.skip = {txid: until for txid, until in self.skip.items() if now < until <= now + HOUR}
        for (txid, number), said in sorted(new.items(), key=lambda item: -item[1]):  # the largest first
            if said <= least or txid in self.skip:
                continue
            if txid not in seen:
                if len(seen) == MOST_NEW:
                    break  # the rest comes at the next look
                try:
                    raw = self.look_up(txid)[0]
                    seen[txid] = payments.outputs(raw) if raw else []
                except Exception:
                    seen[txid] = []
                if not seen[txid]:
                    self.skip[txid] = now + HOUR / 12  # too large to read, or not there yet; it must not keep others waiting
            outputs = seen[txid]
            if 0 <= number < len(outputs) and outputs[number][1] == mine and outputs[number][0] > least:
                self.db.execute("INSERT OR IGNORE INTO coins (txid, number, satoshis) VALUES (?, ?, ?)", (txid, number, outputs[number][0]))

    @contextmanager
    def _alone(self, wait: float = 60):
        """One payment at a time, also when two programs open this folder. A crash lets go of the lock."""
        import fcntl  # not on Windows, where this wallet can't run
        with self.lock, open(self.folder / "lock", "a") as file:
            until = time.monotonic() + wait
            while True:
                try:
                    fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= until:
                        raise Busy("the wallet is busy with something else; try again in a minute") from None
                    time.sleep(0.05)
            yield

    @contextmanager
    def _written_together(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    # --- for the owner only; no buyer can ask this ---------------------------------

    def take_out(self, address: str) -> dict:
        """Everything back to the owner. The limits don't count here. Coins of payments that never arrived are taken too: if such
        a payment still turns up, it and this one spend the same coin, so only one of the two can count."""
        script = payments.pay_script(address)
        try:
            limits = self.limits()
        except Refused:
            limits = dict(LIMITS)
        with self._alone():
            if not self._settle():
                raise Refused("the network can't be reached now, so nothing was sent; try again later")
            there = {(txid, number) for txid, number, _ in self.unspent(self.address)}
            lost = [(row["txid"], row["number"], row["satoshis"]) for row in self.db.execute(
                "SELECT c.*, p.state, p.time FROM coins c LEFT JOIN payments p ON p.txid = c.spent_by WHERE c.spent_by IS NOT NULL AND c.satoshis > ?",
                (self._dust(limits),)) if (row["txid"], row["number"]) in there and not (row["state"] == SENT and row["time"] > self._now() - HOUR)]
            everything = self._free(limits) + lost
            coins = everything[:MOST_INPUTS]
            fee, total = _fee(len(coins), bytes(OUTPUT), limits["fee_per_kb"]), sum(sats for _, _, sats in coins)
            if total <= fee:
                raise Refused(f"the wallet holds {total} satoshis, which is not enough to send")
            row = self._sign(f"taken out {os.urandom(16).hex()}", "", coins, [(total - fee, script)], 0, 0, self._now())
            return {"txid": row["txid"], "satoshis": total - fee, "fee": fee, "state": self._send(row), "coins_left": len(everything) - len(coins)}


# --- the socket between a buyer and the wallet ----------------------------------------
# A file on this computer and not a port, so that no web page and no other computer can reach it.

def serve(wallet: Wallet, path: str | Path, group: str | None = None):
    """Only this user can reach the socket, or also the members of `group`."""
    path = Path(path)

    class Handler(socketserver.StreamRequestHandler):
        def line(self) -> bytes:
            got, until = b"", time.monotonic() + 10  # for the whole line, so that nobody can keep a place by dripping
            while not got.endswith(b"\n") and len(got) < MOST_ASKED:
                self.connection.settimeout(max(0.01, until - time.monotonic()))
                more = self.connection.recv(65536)
                if not more:
                    break
                got += more
            self.connection.settimeout(10)
            return got

        def handle(self):
            try:
                asked = json.loads(self.line())
                if asked.get("ask") == "status":
                    answer = wallet.status()
                elif asked.get("ask") == "pay":
                    answer = wallet.pay(asked.get("advert"), asked.get("quote"))
                else:
                    answer = {"refused": "the wallet can be asked for status or pay"}
            except Refused as reason:
                answer = {"refused": str(reason), "over_limit": isinstance(reason, OverLimit)}
            except (AttributeError, RecursionError, ValueError):
                answer = {"refused": "the request is not in the right form"}
            except OSError:
                return
            except Exception as error:  # say nothing more to the caller than that it did not work
                answer = {"problem": type(error).__name__}
            try:
                self.wfile.write(json.dumps(answer).encode() + b"\n")
            except OSError:
                pass

    class Server(socketserver.ThreadingUnixStreamServer):
        daemon_threads, places = True, threading.BoundedSemaphore(MOST_LINES)

        def process_request(self, request, client):
            if self.places.acquire(blocking=False):
                super().process_request(request, client)
            else:
                self.shutdown_request(request)

        def process_request_thread(self, request, client):
            try:
                super().process_request_thread(request, client)
            finally:
                self.places.release()

        def handle_error(self, request, client):
            pass

    if path.exists() and not stat.S_ISSOCK(path.stat().st_mode):
        raise Refused(f"{path} is something else than a socket")
    path.unlink(missing_ok=True)
    before = os.umask(0o177)
    try:
        server = Server(str(path), Handler)
    finally:
        os.umask(before)
    if group:
        import grp
        os.chown(path, -1, grp.getgrnam(group).gr_gid)
        os.chmod(path, 0o660)
    return server


def main() -> None:
    parser = argparse.ArgumentParser(prog="sensora_client.v3.wallet", description="A small wallet that buys readings inside your limits. For its owner.")
    parser.add_argument("--folder", required=True, help="where the key, the limits and the list of payments are; for you only, not for the agent")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("make", help="a new wallet; prints the address to put a little BSV in")
    limits = commands.add_parser("limits", help="show the limits, or change the ones you name. All are in satoshis, and 0 pays nothing")
    limits.add_argument("--per-purchase", type=int, help="the most for one purchase, network fee included")
    limits.add_argument("--per-day", type=int, help="the most in any 24 hours, network fees included")
    limits.add_argument("--fee-per-kb", type=int, help=f"what the network gets for 1,000 bytes, {MOST_FEE_PER_KB} at most")
    limits.add_argument("--only-owner", action="append", metavar="WALLET_KEY", help="pay only sensors of this owner; repeat it for more, or give 'any'")
    limits.add_argument("--simulated", choices=("yes", "no"), help="also pay for made-up readings, for a test")
    commands.add_parser("status", help="what it holds, and what is left for today")
    run = commands.add_parser("run", help="let buyers on this computer use it")
    run.add_argument("--socket", required=True, help="the file through which they reach it")
    run.add_argument("--group", help="users of this group may use it; without it, only your own user")
    commands.add_parser("take-out", help="send all of it to an address of yours").add_argument("address")
    args = parser.parse_args()
    try:
        if args.command == "make":
            print(f"Put a little BSV in: {Wallet.make(args.folder)}\nIt pays nothing until you set both limits.")
            return
        if args.command == "limits":
            changes = {name: getattr(args, name) for name in ("per_purchase", "per_day", "fee_per_kb") if getattr(args, name) is not None}
            if args.simulated:
                changes["simulated"] = args.simulated == "yes"
            if args.only_owner:
                changes["owners"] = None if args.only_owner == ["any"] else args.only_owner
            print(json.dumps(Wallet.set_limits(args.folder, **changes), indent=1))
            return
        wallet = Wallet(args.folder)
        if args.command == "status":
            print(json.dumps(wallet.status(), indent=1))
        elif args.command == "take-out":
            print(json.dumps(wallet.take_out(args.address), indent=1))
        else:
            server = serve(wallet, args.socket, args.group)
            def keep_up():
                while True:
                    try:
                        wallet.look()
                    except Exception as error:
                        print(f"The last look did not work: {type(error).__name__}", file=sys.stderr, flush=True)
                    time.sleep(LOOK_AGAIN)
            threading.Thread(target=keep_up, daemon=True).start()
            print(f"Paying inside your limits for whoever can open {args.socket}", flush=True)
            server.serve_forever()
    except (Refused, ValueError) as reason:
        sys.exit(f"Not done: {reason}")
    except KeyboardInterrupt:
        pass


class WalletLink:
    """The buyer's end of the socket."""

    def __init__(self, path: str | Path):
        self.path = str(path)

    def _ask(self, asked: dict) -> dict:
        with socket.socket(socket.AF_UNIX) as line:
            line.settimeout(120)
            line.connect(self.path)
            line.sendall(json.dumps(asked).encode() + b"\n")
            with line.makefile("rb") as file:
                answer = json.loads(file.readline(MOST_ASKED) or b"{}")
        if "refused" in answer:
            raise (OverLimit if answer.get("over_limit") else Refused)(f"the wallet says: {answer['refused']}")
        if not answer or "problem" in answer:  # it may have paid; asking again about the same quote tells
            raise OSError(f"the wallet did not answer: {answer.get('problem', 'nothing came back')}")
        return answer

    def status(self) -> dict:
        return self._ask({"ask": "status"})

    def pay(self, advert: dict, quote: dict) -> dict:
        return self._ask({"ask": "pay", "advert": advert, "quote": quote})


if __name__ == "__main__":
    main()
