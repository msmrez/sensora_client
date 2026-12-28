"""The agent wallet, with a made-up network and made-up money. Nothing real is signed, funded or sent."""
import json
import os
import threading

import pytest
from sensora_core import documents, payments, selling
from sensora_core.broadcast import REFUSED, SENT, UNSURE
from sensora_core.documents import Refused
from sensora_core.keys import Key, bsv_address
from test_whole import NOW, START, World

from sensora_client.v3 import Client, OverLimit, agent_tool, wallet
from sensora_client.v3.wallet import Wallet, WalletLink

DAY, HOUR = 86400, 3600


class Network:
    """Stands in for BSV: it knows coins, checks that nothing is spent twice, and can turn payments down."""

    def __init__(self):
        self.known, self.spent, self.says, self.paid = {}, set(), SENT, []

    def give(self, address, *amounts, tag=1):
        outs = [(sats, payments.pay_script(address)) for sats in amounts]
        raw = b"\1\0\0\0\1" + bytes([tag]) * 36 + b"\0" + b"\xff" * 4 + bytes([len(outs)]) + b"".join(wallet._output(*o) for o in outs) + bytes(4)
        self.known[wallet._id(raw)] = raw

    @staticmethod
    def inputs(raw):
        count, at, found = raw[4], 5, []
        for _ in range(count):
            found.append((raw[at:at + 32][::-1].hex(), int.from_bytes(raw[at + 32:at + 36], "little")))
            at += 36 + 1 + raw[at + 36] + 4
        return found

    def unspent(self, address):
        mine = payments.pay_script(address)
        return [(txid, n) for txid, raw in self.known.items() for n, (_, script) in enumerate(payments.outputs(raw))
                if script == mine and (txid, n) not in self.spent]

    def look_up(self, txid):
        return self.known.get(txid), txid in self.known

    def pass_on(self, raw, txid):
        if txid in self.known:
            return SENT
        if self.says != SENT:
            return self.says
        coins = self.inputs(raw)
        if any(coin in self.spent or coin[0] not in self.known for coin in coins):
            return REFUSED
        values = [payments.outputs(self.known[t])[n][0] for t, n in coins]
        assert sum(values) >= sum(sats for sats, _ in payments.outputs(raw))
        self.spent.update(coins)
        self.known[txid] = raw
        self.paid.append(raw)
        return SENT


@pytest.fixture()
def world(tmp_path, monkeypatch):
    made = World(tmp_path, monkeypatch)
    made.net = Network()
    made.sensor.shop.seller.look_up = made.net.look_up
    made.time = [NOW]
    Wallet.make(tmp_path / "wallet")
    Wallet.set_limits(tmp_path / "wallet", per_purchase=500, per_day=1000, simulated=True)
    made.open = lambda: Wallet(tmp_path / "wallet", made.net.pass_on, made.net.look_up, made.net.unspent, lambda: made.time[0])
    made.purse = made.open()
    made.net.give(made.purse.address, 5000)
    yield made
    made.index.shutdown()
    made.sensor.web.shutdown()


def quote(world, hours=1, start=START, now=NOW, key=None):
    order = selling.order(key or Key.new(), world.sensor.key.public, start, start + hours * HOUR)
    return world.sensor.shop.seller.quote(order, now)


def test_what_is_signed_is_what_bsv_signs():
    """The digests were made with another library, @bsv/sdk 4.3.0, for the same transaction and a made-up key."""
    made = json.loads((__import__("pathlib").Path(__file__).parent / "digests.json").read_text())
    outs = b"".join(wallet._output(sats, bytes.fromhex(script)) for sats, script in made["outputs"])
    mine = payments.pay_script(made["address"])
    coins = [tuple(coin) for coin in made["coins"]]
    assert [wallet._digest(coins, i, mine, outs).hex() for i in range(len(coins))] == made["digests"]


def test_pays_the_owner_once_and_keeps_the_change(world):
    one = quote(world, 3)
    paid = world.purse.pay(world.sensor.shop.advert, one)
    raw = world.net.known[paid["txid"]]
    assert payments.pays(raw, bsv_address(world.wallet.public), 72, selling.memo(one)) and paid["state"] == SENT
    assert world.purse.pay(world.sensor.shop.advert, one) == paid and len(world.net.paid) == 1                      # asked twice
    assert world.open().pay(world.sensor.shop.advert, one)["txid"] == paid["txid"] and len(world.net.paid) == 1  # and after a restart
    status = world.purse.status()
    assert status["balance"] == 5000 - 72 - paid["fee"] and status["spent_24_hours"] == 72 + paid["fee"]
    size = len(raw)
    assert size * 100 / 1000 <= paid["fee"] <= size * 100 / 1000 + 2
    world.purse.pay(world.sensor.shop.advert, quote(world, 2))  # from the change of the first
    assert len(world.net.paid) == 2


def test_the_limits_hold(world):
    advert = world.sensor.shop.advert
    with pytest.raises(OverLimit, match="one purchase"):
        world.purse.pay(advert, quote(world, 24))               # 576 satoshis
    Wallet.set_limits(world.folder / "wallet", per_purchase=72)  # the price fits, but not with the fee
    with pytest.raises(OverLimit, match="fee"):
        world.purse.pay(advert, quote(world, 3))
    Wallet.set_limits(world.folder / "wallet", per_purchase=500)
    spent = 0
    with pytest.raises(OverLimit, match="24 hours"):
        while True:
            done = world.purse.pay(advert, quote(world, 10))
            spent += done["satoshis"] + done["fee"]
    assert 700 < spent <= 1000 and world.purse.status()["left_today"] == 1000 - spent
    world.time[0] = NOW - 10 * DAY                               # the clock set back does not help
    with pytest.raises(Refused):
        world.purse.pay(advert, quote(world, 10))
    assert world.purse.status()["left_today"] == 1000 - spent
    Wallet.set_limits(world.folder / "wallet", per_day=0)
    world.time[0] = NOW
    with pytest.raises(OverLimit):
        world.purse.pay(advert, quote(world, 1))


@pytest.mark.parametrize("text", ["", "{}", "[]", '{"per_purchase": "lots"}', '{"per_purchase": 1e9, "per_day": 5}', "null"])
def test_limits_that_cannot_be_read_pay_nothing(world, text):
    (world.folder / "wallet" / "limits.json").write_text(text)
    with pytest.raises(Refused, match="limits"):
        world.purse.pay(world.sensor.shop.advert, quote(world))
    assert world.net.paid == []


def test_only_what_the_sensor_signed_is_paid(world):
    advert, good, thief = world.sensor.shop.advert, quote(world), Key.new()
    body = {k: v for k, v in good.items() if k != "signature"}
    sensor = world.sensor.key
    other = Key.new()
    for bad in ({**good, "pay_to": bsv_address(thief.public)}, {**good, "price_sats": 1}, None, {}, [], "x", 5, {"v": 3, "type": "quote"},
                documents._signed(thief, "quote", {**body, "sensor_key": thief.public}),
                documents._signed(sensor, "quote", {**body, "pay_to": bsv_address(thief.public)}),
                documents._signed(sensor, "quote", {**body, "price_sats": 25}),
                documents._signed(sensor, "quote", {**body, "price_sats": -24, "readings": -12}),
                documents._signed(sensor, "quote", {**body, "pay_before": NOW - 1}),
                documents._signed(sensor, "quote", {**body, "sensor_key": other.public})):
        with pytest.raises(Refused):
            world.purse.pay(advert, bad)
    for bad in (None, {}, {**advert, "port": 1}, {**advert, "owners": [documents.owner_statement(thief, sensor.public, NOW)]}):
        with pytest.raises(Refused):
            world.purse.pay(bad, good)
    assert world.net.paid == [] and world.purse.status()["spent_24_hours"] == 0


def test_a_new_owner_needs_the_old_ones_signature(world):
    world.purse.pay(world.sensor.shop.advert, quote(world))
    thief, sensor = Key.new(), world.sensor
    sensor.owners = documents.change_owner(world.wallet, sensor.owners, NOW, pay_to=bsv_address(Key.new().public))
    moved = sensor._advert(NOW + 1)
    sensor.shop.seller.pay_to = documents.check_owners(sensor.owners)["pay_to"]
    world.purse.pay(moved, quote(world, 2))                                 # the owner signed to be paid elsewhere
    with pytest.raises(Refused, match="known"):
        world.purse.pay(world.sensor.shop.advert, quote(world, 3))          # the old paper no longer counts
    Wallet.set_limits(world.folder / "wallet", owners=[thief.public])
    with pytest.raises(Refused, match="not on the wallet's list"):
        world.purse.pay(moved, quote(world, 4))
    Wallet.set_limits(world.folder / "wallet", owners=[world.wallet.public], simulated=False)
    with pytest.raises(Refused, match="made up"):
        world.purse.pay(moved, quote(world, 4))


def test_a_refused_payment_frees_the_money_and_cannot_count_twice(world):
    advert, one, two = world.sensor.shop.advert, quote(world, 1), quote(world, 2)
    world.net.give(world.purse.address, 9000, tag=2)
    held, sent = [], world.net.pass_on

    def refuse(raw, txid):
        held.append(raw)
        return REFUSED
    world.purse.pass_on = refuse
    with pytest.raises(Refused, match="nothing was paid"):
        world.purse.pay(advert, one)
    assert world.purse.status()["spent_24_hours"] == 0
    world.net.give(world.purse.address, 20000, tag=3)
    world.purse.refresh()
    world.purse.pass_on = sent
    world.purse.pay(advert, two)
    # The refused one turns up later after all: it spends the same coin, so it can't also go through.
    assert sent(held[0], wallet._id(held[0])) == REFUSED


def test_an_unsure_payment_counts_and_is_tried_again_not_replaced(world):
    advert, one = world.sensor.shop.advert, quote(world, 3)
    world.net.says = UNSURE
    first = world.purse.pay(advert, one)
    assert first["state"] == UNSURE and world.purse.status()["spent_24_hours"] == 72 + first["fee"]
    with pytest.raises(Refused, match="not enough"):  # its coin is taken, and its change can't be used yet
        world.purse.pay(advert, quote(world, 2))
    world.net.says = SENT
    assert world.purse.pay(advert, one) == {**first, "state": SENT}
    assert world.purse.pay(advert, quote(world, 2))["state"] == SENT


def test_a_crash_while_sending_does_not_pay_twice(world):
    advert, one = world.sensor.shop.advert, quote(world, 3)

    def crash(raw, txid):
        world.net.pass_on(raw, txid)
        raise KeyboardInterrupt
    world.purse.pass_on = crash
    with pytest.raises(KeyboardInterrupt):
        world.purse.pay(advert, one)
    world.purse.db.close()
    later = world.open()
    assert later.status()["spent_24_hours"] > 72
    assert later.pay(advert, one)["state"] == SENT and len(world.net.paid) == 1


def test_many_at_once_stay_inside_the_day(world):
    advert, quotes, done = world.sensor.shop.advert, [quote(world, 5) for _ in range(12)], []
    second = world.open()  # as if another program had opened the same folder

    def work(purse, one):
        try:
            done.append(purse.pay(advert, one))
        except Refused:
            pass
    threads = [threading.Thread(target=work, args=(second if i % 2 else world.purse, one)) for i, one in enumerate(quotes + quotes)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    total = {item["txid"]: item["satoshis"] + item["fee"] for item in done}
    assert len(total) == len(world.net.paid) and 800 < sum(total.values()) <= 1000


def test_a_lying_coin_service_cannot_make_it_overpay(world):
    world.purse.unspent = lambda address: [("ab" * 32, 0), (list(world.net.known)[0], 7), (list(world.net.known)[0], -1)]
    assert world.purse.refresh() == 0
    with pytest.raises(Refused, match="not enough"):
        world.purse.pay(world.sensor.shop.advert, quote(world))


def test_tiny_coins_from_strangers_do_not_get_in_the_way(world):
    for tag in range(2, 90):
        world.net.give(world.purse.address, 1, tag=tag)
    assert world.purse.pay(world.sensor.shop.advert, quote(world))["fee"] < 40


def test_a_coin_spent_elsewhere_is_forgotten(world):
    advert = world.sensor.shop.advert
    world.purse.refresh()
    world.net.spent.add((list(world.net.known)[0], 0))  # the owner used the key in another program
    world.net.give(world.purse.address, 3000, tag=2)
    for tries in range(4):
        try:
            assert world.purse.pay(advert, quote(world))["state"] == SENT
            break
        except Refused:
            continue
    assert len(world.net.paid) == 1 and tries < 3


def test_the_owner_takes_everything_out(world):
    world.purse.pay(world.sensor.shop.advert, quote(world, 3))
    mine = bsv_address(Key.new().public)
    out = world.purse.take_out(mine)
    assert payments.outputs(world.net.known[out["txid"]]) == [(out["satoshis"], payments.pay_script(mine))] and world.purse.status()["balance"] == 0
    with pytest.raises(ValueError):
        world.purse.take_out("nonsense")


@pytest.mark.skipif(os.name != "posix", reason="file rights work differently here")
def test_an_open_folder_is_refused(world):
    os.chmod(world.folder / "wallet", 0o755)
    with pytest.raises(Refused, match="other users"):
        world.open()


@pytest.fixture()
def served(world):
    path = world.folder / "pay.sock"
    server = wallet.serve(world.purse, path)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield WalletLink(path)
    server.shutdown()


def test_an_agent_buys_by_itself_inside_the_limits(world, served):
    assert os.stat(served.path).st_mode & 0o777 == 0o600
    client = Client(world.url, world.folder / "agent", look_up=world.net.look_up, simulated=True, wallet=served)

    def call(name, **given):
        result = agent_tool.answer(client, {"id": 1, "method": "tools/call", "params": {"name": name, "arguments": given}})["result"]
        text = result["content"][0]["text"]
        return text if result["isError"] else json.loads(text)

    names = [tool["name"] for tool in agent_tool.answer(client, {"id": 2, "method": "tools/list"})["result"]["tools"]]
    assert names[-2:] == ["buy_readings", "wallet_status"]
    sensor = call("find_sensors", kind="temperature_humidity")["sensors"][0]["sensor_id"]
    hour = lambda n: __import__("time").strftime("%Y-%m-%dT%H", __import__("time").gmtime(START + n * HOUR))  # noqa: E731
    done = call("buy_readings", **{"sensor_id": sensor, "from": hour(0), "to": hour(5)})
    assert len(done["readings"]) == 60 and done["satoshis"] == 120 and not done["paid_before"]
    again = call("buy_readings", **{"sensor_id": sensor, "from": hour(0), "to": hour(5)})
    assert again["paid_before"] and again["txid"] == done["txid"] and len(world.net.paid) == 1
    assert "over the limit" in call("buy_readings", **{"sensor_id": sensor, "from": hour(0), "to": hour(24)})
    # Whatever an assistant is talked into, there is nothing here to raise a limit or name an address with.
    call("buy_readings", **{"sensor_id": sensor, "from": hour(6), "to": hour(7), "per_purchase": 10 ** 9, "pay_to": "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"})
    assert payments.outputs(world.net.paid[-1])[0][1] == payments.pay_script(bsv_address(world.wallet.public))
    status = call("wallet_status")
    assert status["per_purchase"] == 500 and status["left_today"] == 1000 - status["spent_24_hours"] and "key" not in json.dumps(status)
    assert isinstance(call("limits", per_day=10 ** 9), str)


def test_the_socket_answers_two_questions_only(world, served):
    for asked in ({}, [], "x", None, {"ask": "take_out", "address": "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"}, {"ask": "set_limits", "per_day": 9},
                  {"ask": "pay"}, {"ask": "pay", "advert": {}, "quote": {}}, {"ask": "pay", "advert": [1], "quote": "a" * 1000}):
        with pytest.raises(Refused):
            served._ask(asked)
    assert world.net.paid == [] and world.purse.limits()["per_day"] == 1000


def test_a_client_that_lost_the_answer_does_not_pay_again(world, served, monkeypatch):
    client = Client(world.url, world.folder / "agent", look_up=world.net.look_up, simulated=True, wallet=served)
    real = served.pay

    def lose(advert, one):
        real(advert, one)
        raise OSError("the line broke")
    served.pay = lose
    with pytest.raises(OSError):
        client.buy(world.id, START, START + HOUR)
    served.pay = real
    done = client.buy(world.id, START, START + HOUR)
    assert done["paid_before"] and len(done["readings"]) == 12 and len(world.net.paid) == 1
