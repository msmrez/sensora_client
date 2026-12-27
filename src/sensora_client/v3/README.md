# Sensora v3 client

For buyers: a person at the command line, a program, or an AI agent. It works with the v3 sensor agent and indexer, and stands beside the old client, which is unchanged.

**It holds no money and never pays by itself.** You pay from your own wallet, or connect one as a function.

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

## In a program

```python
from sensora_client.v3 import Client

client = Client("http://127.0.0.1:8295", most_per_order=50_000, most_per_day=200_000, pay=my_wallet)
done = client.buy(sensor_id, start, end)      # my_wallet(address, satoshis, memo) returns the transaction id
done["readings"], done["warnings"]
```

Nothing can be bought until both limits are set. An order that was paid but not delivered stays in `purchases.json`, and `collect` goes on from there.

## Tests

`python -m pytest -q tests/v3`, with the indexer's `src` on the path too. They run a sensor, an indexer, a gateway and a buyer together, with made-up payments.
