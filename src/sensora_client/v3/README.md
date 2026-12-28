# Sensora v3 client

For buyers: a person at the command line, a program, or an AI agent. It works with the v3 sensor agent and indexer, and stands beside the old client, which is unchanged.

**The client holds no money.** You pay from your own wallet, or let the small [agent wallet](#the-agent-wallet) pay inside limits that you set.

## At the command line

```
export PYTHONPATH=src:/path/to/sensora_agent       # needs sensora_core (branch v3-key-address) and `cryptography`
B="python -m sensora_client.v3 --index http://127.0.0.1:8295 --most-per-order 50000"
$B find --kind pm2_5 --trust 1 --online --sort price
$B check SENSOR_ID
$B price SENSOR_ID 2027-01-30 2027-01-31           # prints the address, amount and memo to pay
$B collect QUOTE_ID TRANSACTION_ID
```

It goes straight to the sensor when this computer has IPv6, and through the indexer's gateway when it hasn't. Either way it checks that the right sensor answered.

## For an AI assistant

`$B tool` runs it as a tool that assistants can load (Model Context Protocol, over standard input and output), with four actions: `find_sensors`, `check_sensor`, `ask_price` and `collect_readings`. It has no action that pays. The assistant pays from its own wallet, under the limits its owner set there.

With a running agent wallet, `$B --wallet /run/sensora-wallet/pay.sock tool` adds two actions: `buy_readings` (a sensor, from and to, nothing else) and `wallet_status`.

## The agent wallet

`wallet.py` is a small program of its own that pays for readings by itself, inside limits that only you can change. A buyer, such as an AI agent, reaches it through a file on the same computer and can ask it two things: pay this sensor's quote, and how much is left. It can't name an address or an amount, raise a limit or see the key.

Before it pays, the wallet itself checks that the sensor signed the quote, that the money goes to the address the sensor's owner signed, that the price is the one in the sensor's advert, that the quote was not paid before, and that price and network fee together fit the limit for one purchase and the limit for any 24 hours. Nothing that a sensor, a listing or a page says can change those.

**Run it as another user than the agent.** The limits hold because the agent can't open the wallet's folder. An agent that runs as you, or as an administrator, can read the key and needs no wallet to spend. On Linux:

```
sudo useradd --system --create-home --home-dir /var/lib/sensora-wallet --shell /usr/sbin/nologin sensora-wallet
sudo groupadd sensora-buyers && sudo usermod -aG sensora-buyers sensora-wallet && sudo usermod -aG sensora-buyers AGENT_USER
W="sudo -u sensora-wallet env -C / PYTHONPATH=/opt/sensora/sensora_client/src:/opt/sensora/sensora_agent python3 -P -m sensora_client.v3.wallet_cli --folder /var/lib/sensora-wallet/money"
$W make                                             # prints the address to put a little BSV in
$W limits --per-purchase 1000 --per-day 5000        # satoshis, network fees included
sudo cp /opt/sensora/sensora_client/deploy/sensora-wallet.service /etc/systemd/system/
sudo systemctl enable --now sensora-wallet          # runs it, now and after every restart
```

The code must be in a place that the agent can't change, as `/opt` is here. Keep `-C /` and `-P` (Python 3.11 or newer): without them Python also loads code from the folder you happen to be in, which could be the agent's. The wallet needs Linux or macOS.

- `$W status` shows what it holds and what is left for today. `$W take-out ADDRESS` sends everything back to you, 200 coins at a time, and keeps buyers away while it does.
- One quote gets one payment. If the network was away, the wallet sends that same payment again by itself, every minute.
- Everything it signed in the last 24 hours counts toward the day, also a payment that was turned down. So a bad day on the network can use up the limit without a purchase. Payments that waited for the network can arrive on a later day than the one they counted for.
- `$W limits --only-owner WALLET_KEY` makes it pay only sensors of owners you chose.
- Changed limits count from the next purchase. Both limits start at 0, and then it pays nothing.
- The key is in `wallet.key` in that folder. Without a copy of it, the money is gone when the disk is.
- To let an agent spend what your sensor earns, sign the sensor's owner statement with `--pay-to` and this wallet's address.

What it can't do: it can't tell good readings from bad ones, so a fooled agent can still waste money, up to your limits. It doesn't ask the index about sales, so an agent that means harm can have it pay a sensor's former owner, inside the limits; `--only-owner` rules that out. It trusts the computer's clock, so keep that in step with the internet (`timedatectl`). When the clock goes back by more than five minutes it signs nothing, until the time is right again or you say `$W clock-is-right`. Put in no more than you would hand over in cash. It has been tested with made-up money only.

## In a program

```python
from sensora_client.v3 import Client

client = Client("http://127.0.0.1:8295", most_per_order=50_000, most_per_day=200_000, pay=my_wallet)
done = client.buy(sensor_id, start, end)      # my_wallet(address, satoshis, memo) returns the transaction id
done["readings"], done["warnings"]
```

Nothing can be bought until both limits are set. An order that was paid but not delivered stays in `purchases.json`, and `collect` goes on from there.

## Tests

`python -m pytest -q tests/v3`, with the indexer's `src` on the path too. They run a sensor, an indexer, a gateway, a wallet and a buyer together, with made-up payments.
