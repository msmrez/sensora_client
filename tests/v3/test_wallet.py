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
        self.asked = []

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
        return [(txid, n, sats) for txid, raw in list(self.known.items()) for n, (sats, script) in enumerate(payments.outputs(raw))
                if script == mine and (txid, n) not in self.spent], True

    def look_up(self, txid):
        return self.known.get(txid), txid in self.known

    def pass_on(self, raw, txid):
        if txid in self.known:
            return SENT
        self.asked.append(txid)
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


def test_a_refused_payment_still_counts_and_its_quote_gets_no_second_one(world):
    """Whoever says "refused" may be wrong, or lying: then the payment arrives after all."""
    advert, one, right = world.sensor.shop.advert, quote(world, 10), world.net.pass_on
    world.net.give(world.purse.address, 9000, tag=2)

    def lie(raw, txid):
        right(raw, txid)
        return REFUSED
    world.purse.pass_on = lie
    for _ in range(3):
        with pytest.raises(Refused, match="turned the payment down"):
            world.purse.pay(advert, one)
    assert len(world.net.paid) == 1
    said = []
    for _ in range(6):
        with pytest.raises(Refused) as told:
            world.purse.pay(advert, quote(world, 10))
        said.append(str(told.value))
    assert "turned the payment down" in said[0] and all("24 hours" in text for text in said[2:])
    paid = sum(payments.outputs(raw)[0][0] for raw in world.net.paid)
    assert 700 < paid <= world.purse.status()["spent_24_hours"] <= 1000
    world.purse.pass_on = right
    world.purse.sent.clear()                              # a minute later
    assert world.purse.pay(advert, one)["state"] == SENT  # the same payment, found to be there


def test_a_truly_refused_payment_gives_its_coin_back(world):
    advert = world.sensor.shop.advert
    world.net.says = REFUSED
    with pytest.raises(Refused, match="turned"):
        world.purse.pay(advert, quote(world, 1))
    world.net.says = SENT
    assert world.purse.status()["balance"] == 5000 and world.purse.pay(advert, quote(world, 2))["state"] == SENT


def test_an_unsure_payment_counts_and_is_tried_again_not_replaced(world):
    advert, one = world.sensor.shop.advert, quote(world, 3)
    world.net.says = UNSURE
    first = world.purse.pay(advert, one)
    assert first["state"] == UNSURE and world.purse.status()["spent_24_hours"] == 72 + first["fee"]
    with pytest.raises(Refused, match="not enough"):  # its coin is taken, and its change can't be used yet
        world.purse.pay(advert, quote(world, 2))
    assert world.purse.status()["not_confirmed_sent"] == 1
    world.net.says = SENT
    world.time[0] += 61
    world.purse.sent.clear()
    status = world.purse.status()                      # nobody has to ask for the quote again
    assert status["not_confirmed_sent"] == 0 and status["balance"] == 5000 - 72 - first["fee"]
    assert world.purse.pay(advert, one) == {**first, "state": SENT} and len(world.net.paid) == 1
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
    world.purse.unspent = lambda address: [("ab" * 32, 0, 9 ** 9), (list(world.net.known)[0], 7, 9 ** 9), (list(world.net.known)[0], -1, 9 ** 9)], True
    assert world.purse.status()["balance"] == 0
    with pytest.raises(Refused, match="not enough"):
        world.purse.pay(world.sensor.shop.advert, quote(world))


def test_tiny_coins_from_strangers_do_not_get_in_the_way(world):
    for tag in range(2, 90):
        world.net.give(world.purse.address, 1, tag=tag)
    assert world.purse.pay(world.sensor.shop.advert, quote(world))["fee"] < 40


def test_a_coin_spent_elsewhere_is_forgotten(world):
    advert = world.sensor.shop.advert
    world.purse.status()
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
    assert out["coins_left"] == 0 and payments.outputs(world.net.known[out["txid"]]) == [(out["satoshis"], payments.pay_script(mine))] and world.purse.status()["balance"] == 0
    with pytest.raises(ValueError):
        world.purse.take_out("nonsense")


def test_take_out_works_after_the_network_was_away(world):
    mine = [bsv_address(Key.new().public) for _ in range(2)]
    world.purse.pay(world.sensor.shop.advert, quote(world, 3))
    world.net.says = UNSURE
    assert world.purse.take_out(mine[0])["state"] == UNSURE
    world.net.says = SENT
    world.purse.db.close()
    later = world.open()
    assert later.status()["not_confirmed_sent"] == 0  # the first one arrived now
    assert payments.outputs(world.net.paid[-1])[0][1] == payments.pay_script(mine[0])
    with pytest.raises(Refused, match="0 satoshis"):
        later.take_out(mine[1])


def test_take_out_with_damaged_limits_and_without_a_network(world):
    (world.folder / "wallet" / "limits.json").write_text("")
    right, world.purse.unspent = world.purse.unspent, lambda address: 1 / 0
    with pytest.raises(Refused, match="can't be asked"):
        world.purse.take_out(bsv_address(Key.new().public))
    world.purse.unspent = right
    assert world.purse.take_out(bsv_address(Key.new().public))["state"] == SENT
    assert Wallet.set_limits(world.folder / "wallet", per_day=5)["per_purchase"] == 0


def test_a_strangers_coin_that_vanishes_does_not_lock_up_our_own(world):
    advert = world.sensor.shop.advert
    Wallet.set_limits(world.folder / "wallet", per_purchase=9000, per_day=90000)
    world.net.give(world.purse.address, 60, tag=9)
    own, stranger = list(world.net.known)
    done = world.purse.take_out(world.purse.address)       # any payment that joins the two coins
    assert len(world.net.inputs(world.net.paid[0])) == 2
    world.net.paid.clear()                                 # the stranger spent that coin elsewhere, so ours is void
    del world.net.known[done["txid"]]
    world.net.spent = {(stranger, 0)}
    for _ in range(4):
        world.time[0] += HOUR + 1
        world.purse.status()
    assert world.purse.status()["balance"] == 5000
    assert world.purse.pay(advert, quote(world, 3, now=world.time[0]))["state"] == SENT


def test_dust_and_unreadable_transactions_do_not_hide_a_deposit(world):
    status = world.purse.status()["balance"]
    for tag in range(2, 120):
        world.net.give(world.purse.address, 1, tag=tag)
    world.net.give(world.purse.address, 40000, tag=120)
    huge, right = "cd" * 32, world.net.look_up

    def look_up(txid):
        if txid == huge:
            raise payments.Unreachable
        return right(txid)
    world.purse.look_up = look_up
    world.purse.unspent = lambda address: ([(huge, 0, 10 ** 9)] + world.net.unspent(address)[0], True)
    world.time[0] += 61
    assert world.purse.status()["balance"] == status + 40000
    out = world.purse.take_out(bsv_address(Key.new().public))
    assert out["satoshis"] + out["fee"] == 45000 and len(world.net.inputs(world.net.paid[0])) == 2


def test_one_signed_quote_can_not_be_made_into_two(world):
    from cryptography.hazmat.primitives.asymmetric import utils
    from sensora_core.keys import ORDER
    one = quote(world)
    r, s = utils.decode_dss_signature(bytes.fromhex(one["signature"]))
    world.purse.pay(world.sensor.shop.advert, one)
    with pytest.raises(Refused, match="signature"):
        world.purse.pay(world.sensor.shop.advert, {**one, "signature": utils.encode_dss_signature(r, ORDER - s).hex()})


def test_a_wallet_without_its_list_of_payments_does_not_start(world):
    (world.folder / "wallet" / "wallet.db").unlink()
    with pytest.raises(Refused, match="wallet.db"):
        world.open()


def test_a_clock_that_was_wrong_does_not_open_the_day_twice(world):
    advert = world.sensor.shop.advert
    world.purse.status()
    world.time[0] = NOW - 3 * DAY
    with pytest.raises(Refused, match="clock"):
        world.purse.pay(advert, quote(world, 10))
    world.time[0] = NOW + 400 * DAY                       # far ahead: what is written down there would block the day until then
    with pytest.raises(Refused):
        world.purse.pay(advert, quote(world, 10))
    world.time[0] = NOW
    with pytest.raises(Refused, match="clock"):
        world.purse.pay(advert, quote(world, 10))
    world.purse.clock_is_right()
    spent = world.purse.pay(advert, quote(world, 10))["satoshis"]
    world.purse.db.execute("UPDATE payments SET time = time + 99999999")
    world.purse.clock_is_right()                          # nothing is forgotten by this
    assert world.purse.status()["spent_24_hours"] > spent


def test_a_clock_that_was_behind_and_is_set_right_does_not_open_the_day_again(world):
    advert, spent = world.sensor.shop.advert, 0
    for day in (0, 2):                                    # a jump forward of two days, while the computer was on for a second
        world.time[0] = NOW + 100 + day * DAY
        with pytest.raises(Refused):
            while True:
                spent += world.purse.pay(world.sensor._advert(world.time[0]), quote(world, 10, now=world.time[0]))["satoshis"]
    assert spent <= 1000


def test_coins_that_vanished_are_not_used(world):
    advert = world.sensor.shop.advert
    for tag in range(2, 12):
        world.net.give(world.purse.address, 9000, tag=tag)
    assert world.purse.status()["balance"] == 95000
    world.net.known = dict(list(world.net.known.items())[:1])
    world.time[0] += 61
    assert world.purse.status()["balance"] == 5000 and world.purse.pay(advert, quote(world, 2))["state"] == SENT


def test_a_payment_that_stays_unsure_gives_its_coin_back_after_a_day(world):
    advert = world.sensor.shop.advert
    world.net.says = UNSURE
    world.purse.pay(advert, quote(world, 2))
    world.time[0] += 3 * HOUR
    assert world.purse.status()["balance"] == 0
    world.time[0] += DAY
    assert world.purse.status()["balance"] == 5000


def test_buyers_wait_while_the_owner_takes_the_money_out(world, served):
    one, during = quote(world), []
    right = world.purse.pass_on

    def pass_on(raw, txid):
        with pytest.raises(OSError):
            served.pay(world.sensor.shop.advert, one)
        during.append(1)
        return right(raw, txid)
    other = world.open()
    other.pass_on = pass_on
    assert other.take_out(bsv_address(Key.new().public))["state"] == SENT and during == [1]
    assert not (world.folder / "wallet" / wallet.TAKING_OUT).exists()


def test_the_list_of_coins_comes_in_pages():
    coins = [{"txid": f"{n:064x}", "vout": 0, "satoshis": n} for n in range(250)]

    def ask(url, capped=100):
        start = int(url.split("from=")[1].split("&")[0])
        return {"unspent": coins[start:start + capped]}
    assert wallet.unspent("x", ask) == ([(c["txid"], 0, c["satoshis"]) for c in coins], True)
    assert wallet.unspent("x", lambda url: {"unspent": coins})[1]   # a service that sends all, whatever is asked
    assert wallet.unspent("x", lambda url: {"unspent": []}) == ([], True)
    with pytest.raises(OSError):
        wallet.unspent("x", lambda url: {"error": 1})

    def breaks(url):
        if "from=0&" not in url:
            raise OSError
        return {"unspent": coins[:100]}
    found, whole = wallet.unspent("x", breaks)
    assert len(found) == 100 and not whole


def test_two_programs_wait_for_each_other(world, monkeypatch):
    import contextlib
    other = world.open()
    with world.purse._alone(), pytest.raises(wallet.Busy), contextlib.ExitStack() as stack:
        stack.enter_context(other._alone(wait=0.1))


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


def test_a_payment_that_was_not_sure_is_sent_again_by_the_next_buy(world, served):
    client = Client(world.url, world.folder / "agent", look_up=world.net.look_up, simulated=True, wallet=served)
    world.net.says = UNSURE
    with pytest.raises(Refused, match="402"):
        client.buy(world.id, START, START + HOUR, tries=1)
    world.net.says = SENT
    world.purse.sent.clear()  # a minute later
    done = client.buy(world.id, START, START + HOUR, tries=1)
    assert done["paid_before"] and len(done["readings"]) == 12 and len(world.net.paid) == 1


def test_two_buyers_of_the_same_hours_pay_once(world, served):
    client, done = Client(world.url, world.folder / "agent", look_up=world.net.look_up, simulated=True, wallet=served), []

    def work():
        try:
            done.append(client.buy(world.id, START, START + HOUR))
        except Refused as reason:
            done.append(str(reason))
    threads = [threading.Thread(target=work) for _ in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(world.net.paid) == 1 and any(isinstance(item, dict) for item in done)


def test_idle_buyers_can_not_take_all_places(world, served):
    import socket
    import time
    lines = []
    for _ in range(wallet.MOST_LINES + 5):
        line = socket.socket(socket.AF_UNIX)
        line.connect(served.path)
        lines.append(line)
    time.sleep(0.3)
    lines[-1].settimeout(2)
    assert lines[-1].recv(1) == b""  # turned away at once
    for line in lines:
        line.close()
    time.sleep(0.3)
    assert served.status()["balance"] == 5000


def test_a_busy_wallet_is_not_a_refusal(world, served):
    client = Client(world.url, world.folder / "agent", look_up=world.net.look_up, simulated=True, wallet=served)
    world.net.says = UNSURE
    with pytest.raises(Refused, match="402"):
        client.buy(world.id, START, START + HOUR, tries=1)
    (world.folder / "wallet" / wallet.TAKING_OUT).touch()
    with pytest.raises(OSError):
        client.buy(world.id, START, START + HOUR, tries=1)
    (world.folder / "wallet" / wallet.TAKING_OUT).unlink()
    world.net.says = SENT
    world.purse.sent.clear()
    assert client.buy(world.id, START, START + HOUR, tries=1)["paid_before"] and len(world.net.paid) == 1


def test_a_refused_order_can_be_bought_again(world, served):
    client = Client(world.url, world.folder / "agent", look_up=world.net.look_up, simulated=True, wallet=served)
    world.net.says = REFUSED
    for _ in range(2):
        with pytest.raises(Refused, match="turned"):
            client.buy(world.id, START, START + HOUR, tries=1)
    world.net.says = SENT
    assert len(client.buy(world.id, START, START + HOUR, tries=1)["readings"]) == 12
