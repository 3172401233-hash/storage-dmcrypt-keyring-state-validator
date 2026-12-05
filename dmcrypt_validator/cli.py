"""Command line entry point: ``python -m dmcrypt_validator validate <scenario.json>``."""

from __future__ import annotations
import argparse
import sys
from typing import List, Optional

from .analyzer import analyze
from .engine import load_scenario, replay_scenario
from .reboot import PersistentConfig, simulate_reboot
from .report import render_text, report_to_json


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python -m dmcrypt_validator",
        description="验证 LUKS/dm-crypt keyring 轮换后的映射密钥、设备归属与恢复顺序",
    )
    sub = parser.add_subparsers(dest="command")

    validate = sub.add_parser("validate", help="重放场景事件并输出验证报告")
    validate.add_argument("scenario", help="场景 JSON 文件路径")
    validate.add_argument("--json", action="store_true", help="输出 JSON 而非中文文本")
    validate.add_argument("--at", type=int, default=None,
                          help="只重放前 N 个事件（用于定位竞争时刻）")
    validate.add_argument("--keep", default=None,
                          help="冲突时优先保留的 mapping 名")
    validate.add_argument("--no-fail", action="store_true",
                          help="即使存在严重/错误 finding 也返回 0")

    reboot = sub.add_parser("reboot", help="按 scenario.persistence 模拟重启后再验证")
    reboot.add_argument("scenario", help="场景 JSON 文件路径")
    reboot.add_argument("--json", action="store_true", help="输出 JSON 而非中文文本")
    reboot.add_argument("--no-fail", action="store_true",
                        help="即使存在严重/错误 finding 也返回 0")

    example = sub.add_parser("example", help="把内置冲突场景写入指定 JSON 路径")
    example.add_argument("output", nargs="?", default="examples/rotation_conflict.json")
    return parser


def _emit(report, as_json):
    if as_json:
        print(report_to_json(report))
    else:
        print(render_text(report))


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Convenience: `python -m dmcrypt_validator scenario.json` == validate.
    if argv and not argv[0].startswith("-") and argv[0] not in ("validate", "reboot", "example"):
        argv = ["validate"] + argv

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "example":
        from .scenarios import write_example_json
        path = write_example_json(args.output)
        print("wrote %s" % path)
        return 0

    if args.command in ("validate", "reboot"):
        scenario = load_scenario(args.scenario)
        state = replay_scenario(scenario)
        if args.command == "validate":
            if getattr(args, "at", None) is not None:
                from .engine import replay
                state = replay(scenario.get("events", []), up_to=args.at)
            report = analyze(state, preferred_survivor=getattr(args, "keep", None),
                             persistence=scenario.get("persistence"))
        else:
            config = PersistentConfig.from_dict(scenario.get("persistence"))
            rebooted = simulate_reboot(state, config)
            report = analyze(rebooted)
        _emit(report, args.json)
        if args.no_fail:
            return 0
        return 1 if not report.summary["healthy"] else 0

    parser.print_help()
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
