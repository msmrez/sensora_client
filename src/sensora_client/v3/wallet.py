"""A small wallet that pays for readings by itself, inside limits that its owner set.

It is a program of its own. The owner makes it, puts a little BSV in it and sets the limits. An AI agent or any other buyer
only gets a socket, where it can ask two things: "pay this sensor's quote" and "how much is left". There is no way to ask for
a payment to an address, for higher limits or for the key.

What it checks, whoever asks and whatever they say:
- It pays only what a sensor signed: the address comes from the owner's signature in the sensor's advert, never from a text.
- The price is the sensor's own price per reading, and with the network fee it is inside the limit for one purchase.
- With all it paid, or may have paid, in the last 24 hours, it is inside the limit for a day.
- One quote is paid once, also when it is asked twice or after a crash.
- A sensor's owner can't change without the signature of the owner it knew.

The limits hold only if the agent can't open this wallet's folder. Run the wallet as another user of the computer than the
agent; README.md says how. And they limit a loss, they don't rule one out: an agent that was fooled can still buy bad readings,
up to the limit. So put in no more than you would hand over in cash.
"""
import argparse
import json
import os
import socket
import socketserver
import sqlite3
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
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
MOST_NEW = 40            # coins to look up at a time
MOST_ASKED = 400_000     # bytes in one request
INPUT, OUTPUT = 149, 34  # bytes of a signed input, and of an output to an address
LAST = b"\xff" * 4       # the sequence number of every input
_PREHASHED = ec.ECDSA(utils.Prehashed(hashes.SHA256()))


class OverLimit(Refused):
    """Over a limit that the owner set."""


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


def unspent(address: str) -> list[tuple[str, int]]:
    """[(txid, output number)] that a service says belong to this address. The amounts are read from the transactions."""
    asked = urllib.request.Request(UNSPENT.format(address), headers={"User-Agent": "sensora"})
    try:
        with urllib.request.urlopen(asked, timeout=15) as answer:
            found = json.loads(answer.read(5_000_000))
        return [(str(item["txid"]), int(item["vout"])) for item in found["unspent"]]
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
        if not (self.folder / "wallet.key").exists():
            raise Refused(f"there is no wallet in {self.folder}")
        if os.name == "posix" and stat.S_IMODE(self.folder.stat().st_mode) & 0o077:
            raise Refused(f"other users can open {self.folder}; run: chmod 700 {self.folder}")
        self.key = Key.load_or_create(self.folder / "wallet.key")
        self.address = bsv_address(self.key.public)
        self.pass_on, self.look_up, self.unspent, self.clock, self.lock = pass_on, look_up, unspent, clock, threading.RLock()
        self.db = sqlite3.connect(self.folder / "wallet.db", check_same_thread=False, timeout=60, isolation_level=None)
        self.db.row_factory, self.looked = sqlite3.Row, 0.0
        self.db.executescript("""
            PRAGMA synchronous = FULL;
            CREATE TABLE IF NOT EXISTS coins (txid TEXT NOT NULL, number INTEGER NOT NULL, satoshis INTEGER NOT NULL, spent_by TEXT,
                                              first INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (txid, number));
            CREATE TABLE IF NOT EXISTS payments (memo TEXT PRIMARY KEY, txid TEXT NOT NULL, raw TEXT NOT NULL, sensor TEXT NOT NULL,
                                                 satoshis INTEGER NOT NULL, fee INTEGER NOT NULL, time INTEGER NOT NULL, state TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS known (sensor TEXT PRIMARY KEY, owners TEXT NOT NULL);
        """)

    @classmethod
    def make(cls, folder: str | Path) -> str:
        """For the owner, once. Returns the address to put money in."""
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        if (folder / "wallet.key").exists():
            raise Refused(f"there is a wallet in {folder} already")
        os.chmod(folder, 0o700)
        address = bsv_address(Key.load_or_create(folder / "wallet.key").public)
        cls.set_limits(folder)
        return address

    @staticmethod
    def set_limits(folder: str | Path, **changes) -> dict:
        """For the owner. A running wallet reads them again before every payment."""
        file = Path(folder) / "limits.json"
        limits = {**LIMITS, **(json.loads(file.read_text()) if file.exists() else {}), **changes}
        Wallet._check_limits(limits)
        part = file.with_suffix(".part")
        part.write_text(json.dumps(limits, indent=1))
        os.replace(part, file)
        return limits

    @staticmethod
    def _check_limits(limits: dict) -> None:
        if set(limits) != set(LIMITS) or any(type(limits[name]) is not int or limits[name] < 0 for name in ("per_purchase", "per_day", "fee_per_kb")) \
                or not 1 <= limits["fee_per_kb"] <= MOST_FEE_PER_KB or type(limits["simulated"]) is not bool \
                or not (limits["owners"] is None or isinstance(limits["owners"], list) and all(isinstance(o, str) for o in limits["owners"])):
            raise Refused("the wallet's limits can't be read, so it pays nothing")

    def limits(self) -> dict:
        try:
            limits = json.loads((self.folder / "limits.json").read_text())
            self._check_limits(limits)
            return limits
        except (OSError, ValueError, TypeError, KeyError) as reason:
            raise reason if isinstance(reason, Refused) else Refused("the wallet's limits can't be read, so it pays nothing") from None

    # --- what a buyer can ask --------------------------------------------------

    def status(self) -> dict:
        with self.lock:
            if self.clock() - self.looked > 60:  # so that money that came in shows, without asking the service at every call
                self.looked = self.clock()
                self.refresh()
            limits, now = self.limits(), self._now()
            spent = self._spent(now)
            return {"address": self.address, "balance": self._balance(), "per_purchase": limits["per_purchase"], "per_day": limits["per_day"],
                    "spent_24_hours": spent, "left_today": max(0, limits["per_day"] - spent), "simulated": limits["simulated"]}

    @reads_strangers
    def pay(self, advert: dict, quote: dict) -> dict:
        """Pays a quote that a sensor signed, once. `advert` is the sensor's own signed advert."""
        with self.lock, self._alone():
            memo = selling.memo(quote)
            before = self.db.execute("SELECT * FROM payments WHERE memo = ?", (memo,)).fetchone()
            if before and before["state"] != REFUSED:
                return self._send(before)
            limits, now = self.limits(), int(self.clock())
            found, terms = self._check(advert, quote, limits, now)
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
            raw = sign(self.key, coins, outputs)
            # Written down before it is sent, so nothing that goes wrong from here on can hide it.
            self.db.execute("INSERT OR REPLACE INTO payments VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (memo, _id(raw), raw.hex(), found["sensor_id"], price, fee, now, UNSURE))
            self.db.execute("INSERT OR REPLACE INTO known VALUES (?, ?)", (found["sensor_id"], json.dumps(found["owners"])))
            self.db.executemany("UPDATE coins SET spent_by = ? WHERE txid = ? AND number = ?", [(_id(raw), txid, number) for txid, number, _ in coins])
            self._save()
            return self._send(self.db.execute("SELECT * FROM payments WHERE memo = ?", (memo,)).fetchone())

    # --- inside ------------------------------------------------------------------

    def _check(self, advert: dict, quote: dict, limits: dict, now: int) -> tuple[dict, dict]:
        """The sensor's advert and the quote's terms, if this is a quote to pay. The limits come after this."""
        row = self.db.execute("SELECT owners FROM known WHERE sensor = ?", (self._named(advert),)).fetchone()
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

    @staticmethod
    def _named(advert: dict) -> str:
        return documents.check_owners(advert["owners"])["sensor_id"]

    def _now(self) -> int:
        """Never earlier than the newest payment, so setting the clock back can't open the day again."""
        newest = self.db.execute("SELECT MAX(time) FROM payments").fetchone()[0] or 0
        return max(int(self.clock()), newest)

    def _spent(self, now: int) -> int:
        """All that was paid or may have been paid in the last 24 hours, with fees."""
        return self.db.execute("SELECT COALESCE(SUM(satoshis + fee), 0) FROM payments WHERE state != ? AND time > ?", (REFUSED, now - DAY)).fetchone()[0]

    def _balance(self) -> int:
        return self.db.execute("SELECT COALESCE(SUM(satoshis), 0) FROM coins WHERE spent_by IS NULL").fetchone()[0]

    def _choose(self, price: int, outputs: list, limits: dict) -> tuple[list, int, int]:
        """(coins, fee, change). Coins of a payment that was turned down come first: should it still get through after all,
        it and the new one can't both count, because they spend the same coin."""
        outs = b"".join(_output(*item) for item in outputs)
        doubt = self.db.execute("SELECT 1 FROM coins WHERE spent_by IS NULL AND first > 1").fetchone()
        for fresh in (bool(doubt), True):  # look for coins only when there is a reason to
            if fresh:
                self.refresh()
            coins, total = [], 0
            for row in self.db.execute("SELECT * FROM coins WHERE spent_by IS NULL ORDER BY first DESC, satoshis DESC, txid LIMIT ?", (MOST_INPUTS,)):
                coins.append((row["txid"], row["number"], row["satoshis"]))
                total += row["satoshis"]
                fee = _fee(len(coins), outs, limits["fee_per_kb"])
                if total >= price + fee:
                    with_change = _fee(len(coins), outs + bytes(OUTPUT), limits["fee_per_kb"])
                    change = total - price - with_change
                    return (coins, with_change, change) if change >= SMALLEST_CHANGE else (coins, total - price, 0)
        raise Refused(f"the wallet holds {self._balance()} satoshis, which is not enough")

    def refresh(self) -> int:
        """Looks for money that came in. The amount is read from the transaction itself, whose id proves it."""
        mine, new = payments.pay_script(self.address), 0
        try:
            there = self.unspent(self.address)
            # A coin that the network turned down twice, and that is no longer there, was spent somewhere else.
            for row in self.db.execute("SELECT txid, number FROM coins WHERE spent_by IS NULL AND first > 1").fetchall():
                if (row["txid"], row["number"]) not in there:
                    self.db.execute("DELETE FROM coins WHERE txid = ? AND number = ?", tuple(row))
            for txid, number in there:
                if self.db.execute("SELECT 1 FROM coins WHERE txid = ? AND number = ?", (txid, number)).fetchone():
                    continue
                new += 1
                if new > MOST_NEW:  # strangers can send any number of tiny coins; the rest comes at the next look
                    break
                raw = self.look_up(txid)[0]
                outputs = payments.outputs(raw) if raw else []
                if 0 <= number < len(outputs) and outputs[number][1] == mine and outputs[number][0] > 0:
                    self.db.execute("INSERT OR IGNORE INTO coins (txid, number, satoshis) VALUES (?, ?, ?)", (txid, number, outputs[number][0]))
        except (OSError, ValueError, IndexError, payments.Unreachable):
            pass  # what is here still counts; the next look may work
        return self._balance()

    def _send(self, row) -> dict:
        """Passes a payment on to the network, again if that is not known to have worked."""
        state = row["state"]
        if state == UNSURE:
            state = self.pass_on(bytes.fromhex(row["raw"]), row["txid"])
            if state == SENT:
                raw, mine = bytes.fromhex(row["raw"]), payments.pay_script(self.address)
                for number, (sats, script) in enumerate(payments.outputs(raw)):
                    if script == mine:  # the change; it can be spent at once
                        self.db.execute("INSERT OR IGNORE INTO coins (txid, number, satoshis) VALUES (?, ?, ?)", (row["txid"], number, sats))
            elif state == REFUSED:
                self.db.execute("UPDATE coins SET spent_by = NULL, first = first + 1 WHERE spent_by = ?", (row["txid"],))
            self.db.execute("UPDATE payments SET state = ? WHERE memo = ?", (state, row["memo"]))
            self._save()
        if state == REFUSED:
            raise Refused("the network turned the payment down, so nothing was paid")
        return {"txid": row["txid"], "satoshis": row["satoshis"], "fee": row["fee"], "state": state}

    def _alone(self):
        """One payment at a time, also when two programs open this folder."""
        wallet = self

        class Alone:
            def __enter__(self):
                wallet.db.execute("BEGIN IMMEDIATE")

            def __exit__(self, kind, *_):
                if wallet.db.in_transaction:  # what must last was saved on the way
                    wallet.db.execute("ROLLBACK" if kind else "COMMIT")
        return Alone()

    def _save(self) -> None:
        self.db.execute("COMMIT")
        self.db.execute("BEGIN IMMEDIATE")

    # --- for the owner only; no buyer can ask this ---------------------------------

    def take_out(self, address: str) -> dict:
        """Everything back to the owner. The limits don't count here."""
        script = payments.pay_script(address)
        with self.lock, self._alone():
            self.refresh()
            coins = [(row["txid"], row["number"], row["satoshis"]) for row in self.db.execute(
                "SELECT * FROM coins WHERE spent_by IS NULL ORDER BY first DESC, satoshis DESC, txid LIMIT ?", (MOST_INPUTS,))]
            fee = _fee(len(coins), bytes(OUTPUT), self.limits()["fee_per_kb"])
            total = sum(sats for _, _, sats in coins)
            if total <= fee:
                raise Refused(f"the wallet holds {total} satoshis, which is not enough to send")
            raw = sign(self.key, coins, [(total - fee, script)])
            row = {"memo": f"taken out {_id(raw)}", "txid": _id(raw), "raw": raw.hex(), "satoshis": total - fee, "fee": fee, "state": UNSURE}
            self.db.execute("INSERT INTO payments VALUES (?, ?, ?, '', 0, 0, ?, ?)", (row["memo"], row["txid"], row["raw"], self._now(), UNSURE))
            self.db.executemany("UPDATE coins SET spent_by = ? WHERE txid = ? AND number = ?", [(row["txid"], txid, number) for txid, number, _ in coins])
            self._save()
            return self._send(row)


# --- the socket between a buyer and the wallet ----------------------------------------
# A file on this computer and not a port, so that no web page and no other computer can reach it.

def serve(wallet: Wallet, path: str | Path, group: str | None = None) -> socketserver.ThreadingUnixStreamServer:
    """Only this user can reach the socket, or also the members of `group`."""
    path = Path(path)

    class Handler(socketserver.StreamRequestHandler):
        timeout = 10

        def handle(self):
            try:
                asked = json.loads(self.rfile.readline(MOST_ASKED))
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
            self.wfile.write(json.dumps(answer).encode() + b"\n")

    class Server(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True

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
