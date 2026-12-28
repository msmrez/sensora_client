"""The owner's commands for the agent wallet: make, limits, status, run and take-out. See README.md in this folder."""
import argparse
import json
import sys
import threading
import time

from sensora_core.documents import Refused

from .wallet import LOOK_AGAIN, MOST_FEE_PER_KB, Wallet, serve


def main() -> None:
    parser = argparse.ArgumentParser(prog="sensora_client.v3.wallet_cli", description="A small wallet that buys readings inside your limits. For its owner.")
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
    commands.add_parser("clock-is-right", help="after this computer's clock had been wrong: go on from the time it shows now")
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
        elif args.command == "clock-is-right":
            print(f"Going on from now. {wallet.clock_is_right()} payments from later times count from now on.")
        else:
            server = serve(wallet, args.socket, args.group)
            def keep_up():
                while True:
                    try:
                        wallet.look()
                    except Exception as error:
                        print(f"The last look did not work: {type(error).__name__}", file=sys.stderr, flush=True)
                    time.sleep(LOOK_AGAIN)
            threading.Thread(target=keep_up, daemon=True).start()
            print(f"Paying inside your limits for whoever can open {args.socket}", flush=True)
            server.serve_forever()
    except (Refused, OSError, ValueError) as reason:
        sys.exit(f"Not done: {reason}")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
