"""Finds a sensor, checks it, asks the price, and collects what was paid for.

It holds no money. A payment is made by the wallet in wallet.py, which keeps its owner's limits by itself, by any other wallet
that you connect as a function, `pay(address, satoshis, memo) -> txid`, or by hand between `price` and `collect`. Limits are
checked here before a wallet is asked, whoever or whatever is buying.
"""
import ipaddress
import json
import os
import socket
import sqlite3
import time
import urllib.parse
from contextlib import contextmanager
from pathlib import Path

from sensora_core import buyer, documents, payments, selling
from sensora_core.documents import Refused
from sensora_core.keys import Key

from .wallet import OverLimit, TurnedDown

DAY = 86400
KEPT = 7 * DAY  # a sensor delivers a paid order for a week


class Client:
    def __init__(self, index: str, folder: str | Path = "sensora_buyer", most_per_order: int = 0, most_per_day: int = 0,
                 pay=None, look_up=payments.look_up, simulated: bool = False, wallet=None):
        """index: the indexer's address. most_per_order, most_per_day: satoshis; nothing can be bought until both are set.
        wallet: a WalletLink; its owner's limits hold whatever is set here, and are taken when nothing is set here.
        simulated: accept sensors with made-up readings, for a test."""
        self.index, self.folder, self.simulated = index.rstrip("/"), Path(folder), simulated
        self.most_per_order, self.most_per_day, self.pay, self.look_up = most_per_order, most_per_day, pay, look_up
        self.wallet = wallet
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.key = Key.load_or_create(self.folder / "buyer.key")  # says who collects; it holds no money

    # --- find -----------------------------------------------------------------

    def find(self, **filters) -> list[dict]:
        """Sensors from the indexer: kind, area, trust, max_price, online, sort, limit, offset. A result whose own signed
        advert doesn't match what the indexer says about it is left out."""
        asked = {name: value for name, value in filters.items() if value not in (None, "", False)}
        if self.simulated:
            asked["simulated"] = 1
        answer = buyer._get(f"{self.index}/v3/sensors?{urllib.parse.urlencode({k: int(v) if v is True else v for k, v in asked.items()})}")
        found = []
        for item in answer.get("sensors", []):
            try:
                advert = documents.check_advert(item["advert"], int(time.time()))
                if advert["sensor_id"] != item["sensor_id"]:
                    continue
                services = advert["services"]  # what the sensor signed counts, not what the index says about it
                found.append({**item, "services": services, "simulated": any(s.get("simulated") for s in services),
                              "price_sats_per_reading": min((s["price_sats_per_reading"] for s in services
                                                             if s.get("price_sats_per_reading")), default=None)})
            except (KeyError, TypeError, Refused):
                continue
        return found

    def _listing(self, sensor_id: str) -> dict:
        if len(sensor_id) != 64 or not all(c in "0123456789abcdef" for c in sensor_id):
            raise Refused("a sensor_id is 64 small hex digits")
        return buyer._get(f"{self.index}/v3/sensors/{sensor_id}")

    def _way(self, sensor_id: str, listing: dict) -> str:
        """The sensor's own address when this computer has IPv6 and the sensor answers there, or else the indexer's gateway.
        The address is the one in the signed advert, and a public one, so an index can't send you into your own network."""
        try:
            advert = documents.check_advert(listing.get("advert"), int(time.time()))
            place, port = advert["address"], advert["port"]
            if advert["sensor_id"] == sensor_id and ipaddress.IPv6Address(place).is_global:
                socket.create_connection((place, port), timeout=4).close()
                return f"http://[{place}]:{port}"
        except (OSError, Refused):
            pass
        return f"{self.index}/v3/via/{sensor_id}"

    def _owners(self, sensor_id: str, listing: dict) -> list[dict] | None:
        """The longest owner chain known for a sensor: from an earlier check here, or from the index. The index learns of a
        sale from the new owner, so a former owner who still runs the sensor can't be paid with an old chain."""
        kept, listed = self._read("known.json", {}).get(sensor_id), (listing.get("advert") or {}).get("owners")
        if listed is not None:
            documents.check_owners(listed)
        if not kept or not listed:
            return kept or listed
        if documents.continues(listed, kept):
            return listed
        if documents.continues(kept, listed):
            return kept
        raise Refused("the index names another owner than the one you knew, and that owner did not sign the change")

    # --- check ----------------------------------------------------------------

    def check(self, sensor_id: str) -> dict:
        """All that can be tested for free. Remembers the owners, so a stolen sensor is noticed the next time."""
        listing = self._listing(sensor_id)
        found = buyer.check_sensor(self._way(sensor_id, listing), withdrawals=listing.get("withdrawals", []),
                                   known=self._owners(sensor_id, listing), look_up=self.look_up, expect=sensor_id)
        with self._alone():
            self._write("known.json", {**self._read("known.json", {}), sensor_id: found["owners"]})
        found["blockchain"].pop("fingerprints")
        return {**{name: value for name, value in found.items() if name != "owners"},
                "trust": listing.get("trust"), "owner_name": listing.get("owner_name")}

    # --- buy ------------------------------------------------------------------

    def price(self, sensor_id: str, start: int, end: int) -> dict:
        """Asks the price of whole hours, in seconds since 1970. Pays nothing. Returns what to pay and a `quote_id`."""
        listing = self._listing(sensor_id)
        way, seen = self._way(sensor_id, listing), {}

        def get(url):
            answer = buyer._get(url)
            seen.setdefault("advert", answer)  # the first question is for the advert; a wallet wants to see it as it was signed
            return answer
        advert = buyer.check_advert(way, get, withdrawals=listing.get("withdrawals", []),
                                    known=self._owners(sensor_id, listing), expect=sensor_id)
        if any(service.get("simulated") for service in advert["services"]) and not self.simulated:
            raise Refused("this sensor's readings are made up")
        order = selling.order(self.key, advert["sensor_key"], start, end)
        quote = buyer.post(way, "/v3/quote", order)["quote"]
        try:
            most = self.most_per_order or (self.wallet.status()["per_purchase"] if self.wallet else 0)
            pay = selling.check_quote(quote, advert, order, most, int(time.time()))
        except Refused as reason:
            raise OverLimit(str(reason)) if "over the limit" in str(reason) else reason from None
        quote_id = selling.memo(quote).removeprefix("sensora3:")
        self._write(f"quote-{quote_id}.json", {"sensor_id": sensor_id, "quote": quote, **seen})
        return {"quote_id": quote_id, **pay}

    def collect(self, quote_id: str, txid: str) -> dict:
        """The readings, their hours and any warnings, after the payment. Can be asked again."""
        kept = self._read(f"quote-{self._clean(quote_id)}.json", None)
        if kept is None:
            raise Refused("there is no such quote here")
        way = self._way(kept["sensor_id"], self._listing(kept["sensor_id"]))
        return selling.collect_all(lambda path, body: buyer.post(way, path, body), self.key, kept["quote"], txid, self.look_up)

    def buy(self, sensor_id: str, start: int, end: int, tries: int = 6, wait: float = 5, again: bool = False) -> dict:
        """Price, payment by the connected wallet, and delivery. The same hours, asked a second time, are collected again and not
        paid again, unless you say `again`. An order that was paid but not delivered goes on from there."""
        if self.pay is None and self.wallet is None:
            raise Refused("no wallet is connected; pay by hand and use collect")
        seen = {item["quote_id"] for item in self._read("purchases.json", [])}
        entry = None if again else self._before(sensor_id, start, end)
        paid_before = entry is not None
        if entry is None:
            entry = self._order(sensor_id, start, end, None if again else seen)
        for left in range(tries - 1, -1, -1):
            try:
                return {**self.collect(entry["quote_id"], entry["txid"]), "satoshis": entry["satoshis"], "txid": entry["txid"], "paid_before": paid_before}
            except (Refused, OSError) as reason:
                later = isinstance(reason, OSError) or any(f"answered {code}" in str(reason) for code in (402, 429, 503, 504))
                if not left or not later:
                    raise
                time.sleep(wait)
        raise AssertionError("not reached")

    def _same(self, made: list[dict], sensor_id: str, start: int, end: int) -> list[dict]:
        return [item for item in made if (item["sensor_id"], item.get("from"), item.get("to")) == (sensor_id, start, end)
                and item["time"] > time.time() - KEPT]

    def _before(self, sensor_id: str, start: int, end: int) -> dict | None:
        """The newest order for the same hours that was paid. The wallet is asked again when it wasn't sure: it sends the same
        payment again, and never a second one for the same quote."""
        for item in self._same(self._read("purchases.json", []), sensor_id, start, end)[::-1]:
            if item["txid"] and item.get("state") not in ("unsure", "refused"):
                return item
            if self.wallet is None:
                raise Refused(f"an earlier order of these hours may have been paid: look in your wallet, and collect quote {item['quote_id']} "
                              "with its transaction, or order again on purpose")
            try:
                return self._by_wallet(item)
            except Refused:
                continue
        return None

    def _order(self, sensor_id: str, start: int, end: int, seen: set | None) -> dict:
        quote = self.price(sensor_id, start, end)
        with self._alone():  # also from another program that uses this folder
            made = self._read("purchases.json", [])
            if seen is not None and any(item["quote_id"] not in seen for item in self._same(made, sensor_id, start, end)):
                raise Refused("these hours are being bought just now by another order; ask again to get them")
            now = int(time.time())
            spent = sum(item["satoshis"] for item in made if item["time"] > now - DAY and item.get("state") != "refused")
            most = self.most_per_day or (self.wallet.status()["per_day"] if self.wallet else 0)
            if spent + quote["satoshis"] > most:
                raise OverLimit(f"this order of {quote['satoshis']} satoshis would go over the limit of {most} a day")
            entry = {"time": now, "sensor_id": sensor_id, "from": start, "to": end, "quote_id": quote["quote_id"], "satoshis": quote["satoshis"], "txid": None}
            self._write("purchases.json", made + [entry])  # counted before the wallet is asked, so a crash can't hide it
        if self.wallet is None:
            return self._note({**entry, "txid": self.pay(quote["address"], quote["satoshis"], quote["memo"])})
        return self._by_wallet(entry)

    def _by_wallet(self, entry: dict) -> dict:
        kept = self._read(f"quote-{entry['quote_id']}.json", None)
        if kept is None:
            raise Refused("there is no such quote here")
        try:
            paid = self.wallet.pay(kept["advert"], kept["quote"])
        except TurnedDown:  # signed, so it could still arrive; the wallet is asked again next time
            self._note({**entry, "state": "refused"})
            raise
        except Refused:  # never signed, so there is nothing to remember
            with self._alone():
                self._write("purchases.json", [item for item in self._read("purchases.json", []) if item["quote_id"] != entry["quote_id"]])
            raise
        return self._note({**entry, "txid": paid["txid"], "state": paid["state"]})

    def _note(self, entry: dict) -> dict:
        with self._alone():
            self._write("purchases.json", [entry if item["quote_id"] == entry["quote_id"] else item for item in self._read("purchases.json", [])])
        return entry

    # --- files ----------------------------------------------------------------

    @contextmanager
    def _alone(self):
        """One program at a time. SQLite's own lock works on every system, and a crash lets go of it."""
        lock = sqlite3.connect(self.folder / "lock.db", timeout=60, isolation_level=None)
        try:
            lock.execute("BEGIN EXCLUSIVE")
            yield
        finally:
            lock.close()

    @staticmethod
    def _clean(quote_id: str) -> str:
        if len(quote_id) != 64 or not quote_id.isalnum():
            raise Refused("a quote_id is 64 hex digits")
        return quote_id

    def _read(self, name: str, other):
        file = self.folder / name
        return json.loads(file.read_text()) if file.exists() else other

    def _write(self, name: str, value) -> None:
        part = self.folder / f".{name}.{os.urandom(6).hex()}"
        part.write_text(json.dumps(value, indent=1))
        os.replace(part, self.folder / name)
