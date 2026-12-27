"""Finds a sensor, checks it, asks the price, and collects what was paid for.

It holds no money. A payment is made by a wallet that you connect as a function, `pay(address, satoshis, memo) -> txid`,
or by hand between `price` and `collect`. Limits are checked here before a wallet is asked, whoever or whatever is buying.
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

DAY = 86400


class OverLimit(Refused):
    """The order is over a limit that the buyer set."""


class Client:
    def __init__(self, index: str, folder: str | Path = "sensora_buyer", most_per_order: int = 0, most_per_day: int = 0,
                 pay=None, look_up=payments.look_up, simulated: bool = False):
        """index: the indexer's address. most_per_order, most_per_day: satoshis; nothing can be bought until both are set.
        simulated: accept sensors with made-up readings, for a test."""
        self.index, self.folder, self.simulated = index.rstrip("/"), Path(folder), simulated
        self.most_per_order, self.most_per_day, self.pay, self.look_up = most_per_order, most_per_day, pay, look_up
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
        way = self._way(sensor_id, listing)
        advert = buyer.check_advert(way, withdrawals=listing.get("withdrawals", []),
                                    known=self._owners(sensor_id, listing), expect=sensor_id)
        if any(service.get("simulated") for service in advert["services"]) and not self.simulated:
            raise Refused("this sensor's readings are made up")
        order = selling.order(self.key, advert["sensor_key"], start, end)
        quote = buyer.post(way, "/v3/quote", order)["quote"]
        try:
            pay = selling.check_quote(quote, advert, order, self.most_per_order, int(time.time()))
        except Refused as reason:
            raise OverLimit(str(reason)) if "over the limit" in str(reason) else reason from None
        quote_id = selling.memo(quote).removeprefix("sensora3:")
        self._write(f"quote-{quote_id}.json", {"sensor_id": sensor_id, "quote": quote})
        return {"quote_id": quote_id, **pay}

    def collect(self, quote_id: str, txid: str) -> dict:
        """The readings, their hours and any warnings, after the payment. Can be asked again."""
        kept = self._read(f"quote-{self._clean(quote_id)}.json", None)
        if kept is None:
            raise Refused("there is no such quote here")
        way = self._way(kept["sensor_id"], self._listing(kept["sensor_id"]))
        return selling.collect_all(lambda path, body: buyer.post(way, path, body), self.key, kept["quote"], txid, self.look_up)

    def buy(self, sensor_id: str, start: int, end: int, tries: int = 6, wait: float = 5) -> dict:
        """Price, payment by the connected wallet, and delivery. Pays once; an order that was paid but not delivered keeps
        its `quote_id` and `txid` in purchases.json, so `collect` can go on from there."""
        if self.pay is None:
            raise Refused("no wallet is connected; pay by hand and use collect")
        quote = self.price(sensor_id, start, end)
        with self._alone():  # also from another program that uses this folder
            made = self._read("purchases.json", [])
            now = int(time.time())
            spent = sum(item["satoshis"] for item in made if item["time"] > now - DAY)
            if spent + quote["satoshis"] > self.most_per_day:
                raise OverLimit(f"this order of {quote['satoshis']} satoshis would go over the limit of {self.most_per_day} a day")
            entry = {"time": now, "sensor_id": sensor_id, "quote_id": quote["quote_id"], "satoshis": quote["satoshis"], "txid": None}
            self._write("purchases.json", made + [entry])  # counted before the wallet is asked, so a crash can't hide it
        entry["txid"] = self.pay(quote["address"], quote["satoshis"], quote["memo"])
        with self._alone():
            self._write("purchases.json", [entry if item["quote_id"] == entry["quote_id"] else item
                                           for item in self._read("purchases.json", [])])
        for left in range(tries - 1, -1, -1):
            try:
                return {**self.collect(quote["quote_id"], entry["txid"]), "satoshis": quote["satoshis"], "txid": entry["txid"]}
            except (Refused, OSError) as reason:
                later = isinstance(reason, OSError) or any(f"answered {code}" in str(reason) for code in (402, 429, 503, 504))
                if not left or not later:
                    raise
                time.sleep(wait)
        raise AssertionError("not reached")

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
