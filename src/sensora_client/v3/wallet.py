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
import json
import os
import random
import socket
import socketserver
import sqlite3
import stat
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
PAGE = 1000
UNSPENT = "https://api.bitails.io/address/{}/unspent"
LIMITS = {"per_purchase": 0, "per_day": 0, "fee_per_kb": 100, "simulated": False, "owners": None}
MOST_FEE_PER_KB = 1000   # satoshis; a mistyped fee must not empty the wallet
SMALLEST_CHANGE = 20     # satoshis; less costs more to spend than it is worth, and goes to the miners
MOST_INPUTS = 200
MOST_NEW = 40            # transactions to look up at a time
MOST_LINES = 16          # buyers that can be connected at once
HOUR = 3600
CLOCK_SLIP = 300         # seconds that the clock may go back
LEAST = 20               # satoshis; a smaller coin is never looked at
TAKING_OUT = "taking-out"  # a file that keeps buyers away while the owner takes the money out
LOOK_AGAIN = 60          # seconds between looks for new money and lost payments
MOST_ASKED = 400_000     # bytes in one request
INPUT, OUTPUT = 149, 34  # bytes of a signed input, and of an output to an address
LAST = b"\xff" * 4       # the sequence number of every input
_PREHASHED = ec.ECDSA(utils.Prehashed(hashes.SHA256()))


class OverLimit(Refused):
    """Over a limit that the owner set."""


class TurnedDown(Refused):
    """It was signed, and the network said no. Asking again sends the same payment again."""


class Busy(OSError):
    """Another program is using the wallet, so nothing is known about what was asked."""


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


def unspent(address: str, ask=None) -> tuple[list[tuple[str, int, int]], bool]:
    """([(txid, output number, satoshis)], whether that is all) that a service says belong to this address. The satoshis only
    say where to look first; what counts is read from the transactions."""
    found, place, until = {}, 0, time.monotonic() + 60
    try:
        while time.monotonic() < until:  # page by page, until one brings nothing new
            page = (ask or _ask_page)(f"{UNSPENT.format(address)}?from={place}&limit={PAGE}")["unspent"]
            before = len(found)
            found.update({(str(item["txid"]), int(item["vout"])): int(item["satoshis"]) for item in page})
            if len(found) == before:
                return [(*coin, sats) for coin, sats in found.items()], True
            place += len(page)
    except (OSError, KeyError, TypeError, ValueError):
        if not found:
            raise OSError("the list of coins could not be read") from None
    return [(*coin, sats) for coin, sats in found.items()], False


def _ask_page(url: str) -> dict:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "sensora"}), timeout=15) as answer:
            return json.loads(answer.read(5_000_000))
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return {"unspent": []}
        raise


def uptime() -> tuple[str, int]:
    """(which start of this computer, seconds since then): a time that nobody can set forward or back."""
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip(), int(time.clock_gettime(time.CLOCK_BOOTTIME))
    except (OSError, AttributeError):  # not Linux: count from the start of this program
        return _THIS_RUN, int(time.monotonic())


_THIS_RUN = os.urandom(8).hex()


# --- the wallet -------------------------------------------------------------------

class Wallet:
    def __init__(self, folder: str | Path, pass_on=broadcast.pass_on, look_up=payments.look_up, unspent=unspent, clock=time.time,
                 uptime=uptime):
        self.folder = Path(folder)
        for name in ("wallet.key", "wallet.db"):
            if not (self.folder / name).exists():  # without its list of payments it would pay again
                raise Refused(f"there is no {name} in {self.folder}")
        if os.name == "posix" and stat.S_IMODE(self.folder.stat().st_mode) & 0o077:
            raise Refused(f"other users can open {self.folder}; run: chmod 700 {self.folder}")
        self.key = Key.load_or_create(self.folder / "wallet.key")
        self.address = bsv_address(self.key.public)
        self.pass_on, self.look_up, self.unspent, self.clock, self.uptime = pass_on, look_up, unspent, clock, uptime
        self.lock, self.looked, self.skip, self.sent, self.there = threading.RLock(), 0.0, {}, {}, {}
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
                                                 time INTEGER NOT NULL, state TEXT NOT NULL, boot TEXT NOT NULL, up INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS clock (one INTEGER PRIMARY KEY CHECK (one = 1), latest INTEGER NOT NULL);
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
        db = cls._database(folder)
        db.execute("INSERT INTO clock VALUES (1, ?)", (int(time.time()),))
        db.close()
        return bsv_address(Key.load_or_create(folder / "wallet.key").public)

    @classmethod
    def set_limits(cls, folder: str | Path, **changes) -> dict:
        """For the owner. A running wallet reads them again before every payment."""
        try:
            limits = {**cls.read_limits(folder), **changes}
        except Refused:  # there are none yet, or they are damaged: start from zero
            limits = {**LIMITS, **changes}
        try:
            cls._check_limits(limits)
        except Refused:
            raise Refused(f"limits are whole numbers of 0 or more, and the fee is 1 to {MOST_FEE_PER_KB}") from None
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
            self._watch_clock()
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
        """Never earlier than the latest time seen, so that a clock which went back can't open the day again."""
        latest = self.db.execute("SELECT latest FROM clock").fetchone()
        return max(int(self.clock()), latest["latest"] if latest else 0)

    def _watch_clock(self) -> None:
        """Remembers the latest time. A payment that is written down under a wrong, earlier time would soon stop counting."""
        now = self._now()
        if now - self.clock() > CLOCK_SLIP:
            raise Refused("the computer's clock is behind the latest time this wallet saw, so it signs nothing; its owner can set this right")
        self.db.execute("INSERT INTO clock VALUES (1, ?) ON CONFLICT DO UPDATE SET latest = excluded.latest", (now,))

    def _is_fresh(self, row, age: int = HOUR) -> bool:
        return -CLOCK_SLIP <= self.clock() - row["time"] < age

    def _spent(self, now: int) -> int:
        """All that was signed in the last 24 hours, with fees, whatever became of it. Also by the time that this computer has
        been on, because a clock that was behind and then set right would open the day again."""
        boot, up = self.uptime()
        return self.db.execute("SELECT COALESCE(SUM(satoshis + fee), 0) FROM payments WHERE time > ? OR (boot = ? AND up > ?)",
                               (now - DAY, boot, up - DAY)).fetchone()[0]

    @staticmethod
    def _dust(limits: dict) -> int:
        """A coin of this or less costs more to spend than it brings. Strangers can send any number of them."""
        return max(LEAST, INPUT * limits["fee_per_kb"] // 1000)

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
            self.db.execute("INSERT INTO payments VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (memo, txid, raw.hex(), json.dumps(coins), sensor, sats, fee, now, UNSURE, *self.uptime()))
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
        if not again and time.monotonic() - self.sent.get(txid, -LOOK_AGAIN) < LOOK_AGAIN - 1:
            return row["state"]  # asked again and again: once a minute is enough for the network
        self.sent[txid] = time.monotonic()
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
            raise TurnedDown("the network turned the payment down; it still counts toward the day, in case it gets through after all")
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
                    self._watch_clock()
                    self._settle()
            except (Busy, Refused):
                pass

    def _settle(self) -> bool:
        """Sends payments again that may not have arrived, and brings the coins up to date. False if the coins could not all be seen."""
        for row in self.db.execute("SELECT * FROM payments WHERE state = ? ORDER BY RANDOM() LIMIT 5", (UNSURE,)).fetchall():
            if self._send(row) == UNSURE:
                break  # the network is still out of reach
        try:
            coins, whole = self.unspent(self.address)
            self.there = {(str(txid), int(number)): int(sats) for txid, number, sats in coins}
        except Exception:
            self.there = {}
            return False  # what is here still counts; the next look may work
        there, mine = self.there, {row["txid"]: row for row in self.db.execute("SELECT * FROM payments")}
        kept = {(row["txid"], row["number"]): row for row in self.db.execute("SELECT * FROM coins")}
        stale = []
        for place, coin in kept.items():
            made, spender = mine.get(coin["txid"]), mine.get(coin["spent_by"])
            if coin["spent_by"] is None and place not in there and whole and not (made and made["state"] == SENT and self._is_fresh(made)):
                self.db.execute("DELETE FROM coins WHERE txid = ? AND number = ?", place)  # spent somewhere else, or it never came
            elif spender and place in there and spender["state"] == SENT and not self._is_fresh(spender):
                stale.append(spender)
            elif spender and place in there and spender["state"] == UNSURE and not self._is_fresh(spender, DAY):
                # Free after a day. If the old payment still arrives, it and a new one spend the same coin, so only one counts.
                self.db.execute("UPDATE coins SET spent_by = NULL, failed = failed + 1 WHERE txid = ? AND number = ?", place)
        if stale:  # paid an hour ago and the coin is still there: that payment was lost, or never sent
            self._send(random.choice(stale), again=True)
        self._take_in({place: sats for place, sats in there.items() if place not in kept})
        return whole

    def _take_in(self, new: dict[tuple[str, int], int]) -> None:
        """Coins that came in. The amount is read from the transaction itself, whose id proves it."""
        mine, now, seen = payments.pay_script(self.address), self.clock(), {}
        try:
            least = self._dust(self.limits())
        except Refused:
            least = LEAST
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
    def _alone(self, wait: float = 60, owner: bool = False):
        """One payment at a time, also when two programs open this folder. A crash lets go of the lock."""
        import fcntl  # not on Windows, where this wallet can't run
        with self.lock, open(self.folder / "lock", "a") as file:
            until, closed = time.monotonic() + wait, self.folder / TAKING_OUT
            if not owner and closed.exists() and abs(time.time() - closed.stat().st_mtime) < 600:  # older: left by a crash
                raise Busy("the owner is taking the money out")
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
        closed = self.folder / TAKING_OUT
        closed.touch()
        try:
            with self._alone(owner=True):
                whole = self._settle()  # when the network can't be asked, what is known here goes out
                lost = [(row["txid"], row["number"], row["satoshis"]) for row in self.db.execute(
                    "SELECT c.*, p.state, p.time FROM coins c LEFT JOIN payments p ON p.txid = c.spent_by WHERE c.spent_by IS NOT NULL AND c.satoshis > ?",
                    (self._dust(limits),)) if (row["txid"], row["number"]) in self.there and not (row["state"] == SENT and self._is_fresh(row))]
                everything = self._free(limits) + lost
                coins = everything[:MOST_INPUTS]
                fee, total = _fee(len(coins), bytes(OUTPUT), limits["fee_per_kb"]), sum(sats for _, _, sats in coins)
                if total <= fee:
                    raise Refused(f"the wallet holds {total} satoshis, which is not enough to send" if whole else
                                  "the network can't be asked about this wallet's money now; try again later")
                row = self._sign(f"taken out {os.urandom(16).hex()}", "", coins, [(total - fee, script)], 0, 0, self._now())
                return {"txid": row["txid"], "satoshis": total - fee, "fee": fee, "state": self._send(row), "coins_left": len(everything) - len(coins)}
        finally:
            closed.unlink(missing_ok=True)

    def clock_is_right(self) -> int:
        """After the clock had been wrong: takes the time it shows now as the right one. Payments that were written down under a
        later time count from now on. Returns how many."""
        with self._alone(owner=True), self._written_together():
            now = int(self.clock())
            self.db.execute("INSERT INTO clock VALUES (1, ?) ON CONFLICT DO UPDATE SET latest = excluded.latest", (now,))
            return self.db.execute("UPDATE payments SET time = ? WHERE time > ?", (now, now)).rowcount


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
                answer = {"refused": str(reason), "kind": type(reason).__name__}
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
            raise {"OverLimit": OverLimit, "TurnedDown": TurnedDown}.get(answer.get("kind"), Refused)(f"the wallet says: {answer['refused']}")
        if not answer or "problem" in answer:  # it may have paid; asking again about the same quote tells
            raise OSError(f"the wallet did not answer: {answer.get('problem', 'nothing came back')}")
        return answer

    def status(self) -> dict:
        return self._ask({"ask": "status"})

    def pay(self, advert: dict, quote: dict) -> dict:
        return self._ask({"ask": "pay", "advert": advert, "quote": quote})
