"""Every part together, over real local connections: sensor, indexer, gateway and buyer. Payments are made up.

PYTHONPATH=src:/path/to/sensora_agent:/path/to/sensora_indexer/src python -m pytest -q tests/v3
"""
import json
import subprocess
import sys
import threading
import time

import pytest
from sensora_core import address, buyer, documents, payments, proof, selling, server
from sensora_core import __main__ as program
from sensora_core.documents import Refused
from sensora_core.encoding import sha256
from sensora_core.keys import Key, public_der
from sensora_indexer.v3 import api, gateway, prober
from sensora_indexer.v3.registry import Registry

from sensora_client.v3 import Client, OverLimit, agent_tool

NOW = int(time.time())
HOUR = NOW - NOW % 3600
START = HOUR - 30 * 3600


class Chain:
    """Stands in for the BSV network and for wallets. No money exists here."""

    def __init__(self):
        self.known = {}

    def pay(self, address, sats, memo):
        outs = [(sats, payments.pay_script(address)), (0, payments.memo_script(memo))]
        raw = b"\1\0\0\0\1" + bytes(36) + b"\0" + b"\xff" * 4 + bytes([len(outs)])
        raw += b"".join(v.to_bytes(8, "little") + bytes([len(s)]) + s for v, s in outs) + bytes(4)
        txid = sha256(sha256(raw))[::-1].hex()
        self.known[txid] = raw
        return txid

    def look_up(self, txid):
        return self.known.get(txid), txid in self.known


class World:
    def __init__(self, folder, monkeypatch):
        self.chain, self.wallet, self.folder = Chain(), Key.new(), folder
        self.registry = Registry(":memory:")
        self.registry.invite(self.wallet.public, "Garden Lab", NOW)
        self.down = False
        way = gateway.Gateway(self.registry, self.load)
        self.index = api.make_server("127.0.0.1", 0, api.Api(self.registry, way))
        threading.Thread(target=self.index.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.index.server_port}"
        # The sensor's advert names its IPv6 address; it listens on 127.0.0.1, and `load` leads from one to the other.
        real = server.make_server
        monkeypatch.setattr(server, "make_server", lambda host, port, shop: real("127.0.0.1", 0, shop))
        key = Key.load_or_create(folder / "sensor.key")
        (folder / "owner.json").write_text(json.dumps([documents.owner_statement(self.wallet, key.public, NOW - 9)]))
        (folder / "config.json").write_text(json.dumps({
            "owner_statement": str(folder / "owner.json"), "prefix": "2a01:4f8:1:2::/64", "port": 8291, "every_seconds": 300,
            "area": "tnke7", "price_sats_per_reading": 2, "indexers": [self.url], "source": {"simulated": True}}))
        self.sensor = program.Sensor(folder / "config.json", folder)
        self.sensor.shop.seller.look_up = self.chain.look_up
        threading.Thread(target=self.sensor.web.serve_forever, daemon=True).start()
        for at in range(START, HOUR, 300):
            self.sensor.store.add(proof.reading(at, "temperature_humidity", {"temperature_c": "21.3", "humidity_pct": "55.0"}))
        self.sensor.step(NOW)
        self.id = self.registry.find(NOW, simulated=True)[1][0]["sensor_id"]
        assert prober.test_all(self.registry, lambda url: self.load(url, 30), NOW, look_up=self.chain.look_up) == {"good": 1}

    def load(self, url, seconds, body=None):
        if self.down:
            raise ConnectionRefusedError
        there, here = f"http://[{self.sensor.shop.advert['address']}]:8291", f"http://127.0.0.1:{self.sensor.web.server_port}"
        return buyer._load(url.replace(there, here), seconds, body)

    def client(self, name="buyer", **changes):
        return Client(self.url, self.folder / name, **{"most_per_order": 1000, "most_per_day": 2000, "pay": self.chain.pay,
                                                        "look_up": self.chain.look_up, "simulated": True, **changes})


@pytest.fixture()
def world(tmp_path, monkeypatch):
    made = World(tmp_path, monkeypatch)
    yield made
    made.index.shutdown()
    made.sensor.web.shutdown()


def test_a_program_buys_a_day_without_ipv6(world):
    client = world.client()
    assert [item["sensor_id"] for item in client.find(kind="temperature_humidity", area="tnk", trust=1, online=True)] == [world.id]
    found = client.check(world.id)
    assert found["owner_name"] == "Garden Lab" and any("gateway" in warning for warning in found["warnings"])
    done = client.buy(world.id, START, START + 86400)
    assert len(done["readings"]) == 288 and done["satoshis"] == 576
    assert done["warnings"] == ["24 of 24 hours: not recorded on the blockchain."]
    assert client.collect(client._read("purchases.json", [])[0]["quote_id"], done["txid"])["readings"] == done["readings"]


def test_limits_stop_an_order_before_the_wallet(world):
    asked = []
    client = world.client(pay=lambda *a: asked.append(a), most_per_order=500)
    with pytest.raises(OverLimit):
        client.buy(world.id, START, START + 86400)
    with pytest.raises(OverLimit):
        world.client("none", most_per_order=0).buy(world.id, START, START + 3600)
    assert asked == []
    careful = world.client("careful", most_per_day=1000)
    careful.buy(world.id, START, START + 86400)
    assert careful.buy(world.id, START, START + 86400)["paid_before"] and len(world.chain.known) == 1  # the same hours are not paid twice
    with pytest.raises(OverLimit, match="a day"):
        careful.buy(world.id, START, START + 86400, again=True)
    with pytest.raises(OverLimit, match="a day"):  # also after a restart
        world.client("careful", most_per_day=1000).buy(world.id, START + 3600, START + 90000)
    with pytest.raises(Refused, match="no wallet"):
        world.client(pay=None).buy(world.id, START, START + 3600)


def test_paid_but_not_delivered_can_go_on(world):
    client = world.client()

    def pay_and_lose_the_sensor(*args):
        world.down = True
        return world.chain.pay(*args)

    client.pay = pay_and_lose_the_sensor
    with pytest.raises((Refused, OSError)):
        client.buy(world.id, START, START + 3600, tries=2, wait=0)
    world.down = False
    kept = client._read("purchases.json", [])[-1]
    assert kept["txid"] and len(client.collect(kept["quote_id"], kept["txid"])["readings"]) == 12


def test_a_failed_wallet_still_counts_toward_the_day(world):
    def broken(*args):
        raise RuntimeError("the wallet stopped")
    client = world.client(pay=broken, most_per_day=30)
    with pytest.raises(RuntimeError):
        client.buy(world.id, START, START + 3600)
    with pytest.raises(Refused, match="may have been paid"):  # before it stopped
        client.buy(world.id, START, START + 3600)
    with pytest.raises(OverLimit):
        client.buy(world.id, START, START + 3600, again=True)


def test_real_buyers_are_not_shown_made_up_readings(world):
    client = world.client(simulated=False)
    assert client.find() == []
    with pytest.raises(Refused, match="made up"):
        client.price(world.id, START, START + 3600)


def test_stolen_sensor_is_noticed_by_a_returning_buyer(world):
    client, thief, sensor = world.client(), Key.new(), world.sensor
    client.check(world.id)
    sensor.owners = [documents.owner_statement(thief, sensor.key.public, NOW)]
    sensor.shop.advert = sensor._advert(NOW + 1)
    with pytest.raises(Refused):
        client.buy(world.id, START, START + 3600)
    world.registry.open_to_all = True
    with pytest.raises(Refused, match="another owner's sensor"):
        world.registry.add_advert(sensor.shop.advert, NOW + 1)
    assert world.chain.known == {}  # nobody was paid


def test_lying_index_is_noticed(world, monkeypatch):
    client = world.client()
    real = buyer._get

    def lying(url):
        answer = real(url)
        for item in answer.get("sensors", []):
            item["sensor_id"] = "00" * 32
        return answer
    monkeypatch.setattr(buyer, "_get", lying)
    assert client.find() == []


def test_an_assistant_does_it_all_through_the_tool(world):
    client = world.client(pay=None)

    def call(name, **given):
        result = agent_tool.answer(client, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                            "params": {"name": name, "arguments": given}})["result"]
        text = result["content"][0]["text"]
        return text if result["isError"] else json.loads(text)

    hello = agent_tool.answer(client, {"id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
    assert hello["result"]["protocolVersion"] == "2025-06-18"
    names = {tool["name"] for tool in agent_tool.answer(client, {"id": 2, "method": "tools/list"})["result"]["tools"]}
    assert names == {"find_sensors", "check_sensor", "ask_price", "collect_readings"}  # and none that pays
    sensor = call("find_sensors", kind="temperature_humidity", sort="price")["sensors"][0]
    assert call("check_sensor", sensor_id=sensor["sensor_id"])["sample"]
    first, last = (time.strftime("%Y-%m-%dT%H", time.gmtime(t)) for t in (START, START + 7200))
    quote = call("ask_price", **{"sensor_id": sensor["sensor_id"], "from": first, "to": last})
    assert "402" in call("collect_readings", quote_id=quote["quote_id"], txid="ab" * 32)
    txid = world.chain.pay(quote["address"], quote["satoshis"], quote["memo"])
    assert len(call("collect_readings", quote_id=quote["quote_id"], txid=txid)["readings"]) == 24
    for name, given in (("ask_price", {}), ("check_sensor", {"sensor_id": "../x"}), ("nothing", {}),
                        ("collect_readings", {"quote_id": "../../etc/passwd", "txid": txid})):
        assert isinstance(call(name, **given), str)
    assert agent_tool.answer(client, {"method": "notifications/initialized"}) is None
    assert agent_tool.answer(client, {"id": 3, "method": "x"})["error"]["code"] == -32601


def test_the_tool_runs_as_a_program(world):
    messages = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "find_sensors", "arguments": {}}}]
    done = subprocess.run([sys.executable, "-m", "sensora_client.v3", "--index", world.url, "--folder", str(world.folder / "x"),
                           "--simulated", "tool"], input="\n".join(map(json.dumps, messages)) + "\nnot json\n",
                          capture_output=True, text=True, timeout=30)
    answers = [json.loads(line) for line in done.stdout.splitlines()]
    assert [item["id"] for item in answers] == [1, 2, None]
    assert json.loads(answers[1]["result"]["content"][0]["text"])["sensors"][0]["sensor_id"] == world.id


def test_the_command_line(world):
    def command(*args):
        done = subprocess.run([sys.executable, "-m", "sensora_client.v3", "--index", world.url, "--folder", str(world.folder / "y"),
                               "--most-per-order", "100", "--simulated", *args], capture_output=True, text=True, timeout=30)
        return json.loads(done.stdout) if done.returncode == 0 else done.stderr
    assert command("find", "--online")[0]["sensor_id"] == world.id
    first, last = (time.strftime("%Y-%m-%dT%H", time.gmtime(t)) for t in (START, START + 3600))
    quote = command("price", world.id, first, last)
    txid = world.chain.pay(quote["address"], quote["satoshis"], quote["memo"])
    # This command looks receipts up for real; there are none, so nothing is asked.
    assert len(command("collect", quote["quote_id"], txid)["readings"]) == 12
    assert "Refused" in command("price", world.id, "2027-01-01T00", "2026-01-01T00")


# --- attacks that an independent check found -----------------------------------------

def test_a_former_owner_is_not_paid(world):
    """The sensor is sold and listed by its new owner. The old one keeps it running with the old papers."""
    client, new, spare, old = world.client(), Key.new(), Key.new(), world.sensor.shop.advert
    offer = documents.change_owner(world.wallet, world.sensor.owners, NOW, new.public, spare.public)
    sold = documents.accept_owner(new, offer, spare.public)
    world.registry.invite(new.public, "New Lab", NOW)
    world.registry.add_advert(documents.advert(spare, sold, "2a01:4f8:1:2::/64", address.find_modifier(public_der(spare.public)),
                                               8291, old["services"], NOW + 1), NOW + 1)
    for act in (lambda: client.check(world.id), lambda: client.buy(world.id, START, START + 3600)):
        with pytest.raises((Refused, OSError)):
            act()
    assert world.chain.known == {}


def test_two_programs_share_one_daily_limit(world):
    clients = [world.client("shared", most_per_day=60) for _ in range(6)]  # room for two orders of 24
    results = []

    def go(client):
        try:
            results.append(client.buy(world.id, START, START + 3600, again=True)["satoshis"])
        except OverLimit:
            results.append(0)

    threads = [threading.Thread(target=go, args=(client,)) for client in clients]
    [t.start() for t in threads], [t.join() for t in threads]
    assert sorted(results) == [0, 0, 0, 0, 24, 24]
    assert len(clients[0]._read("purchases.json", [])) == 2 and all(item["txid"] for item in clients[0]._read("purchases.json", []))


def test_the_index_cannot_send_a_buyer_elsewhere(world, monkeypatch):
    client, asked = world.client(), []
    monkeypatch.setattr("socket.create_connection", lambda place, **k: asked.append(place) or (_ for _ in ()).throw(OSError()))
    listing = world.registry.one(world.id, NOW)
    client._way(world.id, {**listing, "url": "http://[::1]:22"})
    assert asked == [(world.sensor.shop.advert["address"], 8291)]


def test_the_index_cannot_change_what_a_sensor_says(world, monkeypatch):
    real = buyer._get

    def lying(url):
        answer = real(url)
        for item in answer.get("sensors", []):
            item.update(simulated=False, price_sats_per_reading=1, services=[])
        return answer
    monkeypatch.setattr(buyer, "_get", lying)
    [item] = world.client().find()
    assert item["simulated"] is True and item["price_sats_per_reading"] == 2 and item["services"]


def test_odd_messages_do_not_stop_the_tool(world, monkeypatch):
    client = world.client()
    for message in ({"id": 1, "method": "tools/call", "params": [1]}, {"id": 1, "method": "tools/call", "params": {"name": "check_sensor", "arguments": 5}},
                    {"id": 1, "method": "initialize", "params": "x"}):
        assert agent_tool.answer(client, message)["id"] == 1

    def broken(*a, **k):
        raise OverflowError("x")
    monkeypatch.setattr(client, "find", broken)
    assert agent_tool.answer(client, {"id": 1, "method": "tools/call", "params": {"name": "find_sensors"}})["result"]["isError"]
