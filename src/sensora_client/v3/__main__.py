"""python -m sensora_client.v3 --index http://127.0.0.1:8295 find --kind pm2_5"""
import argparse
import json
import sys

from sensora_core.documents import Refused

from . import agent_tool
from .wallet import WalletLink
from .client import Client


def main() -> None:
    parser = argparse.ArgumentParser(prog="sensora_client.v3")
    parser.add_argument("--index", required=True, help="the indexer's address")
    parser.add_argument("--folder", default="sensora_buyer", help="where quotes and the collecting key are kept")
    parser.add_argument("--most-per-order", type=int, default=0, help="satoshis; a higher price is refused")
    parser.add_argument("--simulated", action="store_true", help="accept made-up readings, for a test")
    parser.add_argument("--wallet", metavar="SOCKET", help="the socket of a running wallet (wallet.py), to buy inside its owner's limits")
    commands = parser.add_subparsers(dest="command", required=True)
    find = commands.add_parser("find")
    for name in ("kind", "area", "sort"):
        find.add_argument(f"--{name}")
    for name in ("trust", "max-price", "limit"):
        find.add_argument(f"--{name}", type=int)
    find.add_argument("--online", action="store_true")
    commands.add_parser("check").add_argument("sensor_id")
    price = commands.add_parser("price", help="ask the price; pays nothing")
    for name in ("sensor_id", "start", "end"):
        price.add_argument(name)
    collect = commands.add_parser("collect", help="get the readings after your own wallet has paid")
    collect.add_argument("quote_id")
    collect.add_argument("txid")
    buy = commands.add_parser("buy", help="ask the price, pay from the wallet and get the readings")
    for name in ("sensor_id", "start", "end"):
        buy.add_argument(name)
    commands.add_parser("tool", help="run as a tool for an AI assistant")
    args = parser.parse_args()
    client = Client(args.index, args.folder, args.most_per_order, simulated=args.simulated,
                    wallet=WalletLink(args.wallet) if args.wallet else None)
    if args.command == "tool":
        return agent_tool.run(client)
    act = {
        "find": lambda: client.find(kind=args.kind, area=args.area, sort=args.sort, trust=args.trust, max_price=args.max_price,
                                    limit=args.limit, online=args.online),
        "check": lambda: client.check(args.sensor_id),
        "price": lambda: client.price(args.sensor_id, agent_tool.when(args.start), agent_tool.when(args.end)),
        "buy": lambda: client.buy(args.sensor_id, agent_tool.when(args.start), agent_tool.when(args.end)),
        "collect": lambda: client.collect(args.quote_id, args.txid),
    }
    try:
        print(json.dumps(act[args.command](), indent=2, ensure_ascii=False))
    except (Refused, ValueError) as reason:
        sys.exit(f"Refused: {reason}")
    except OSError as reason:
        sys.exit(f"Could not be reached: {reason}")


if __name__ == "__main__":
    main()
