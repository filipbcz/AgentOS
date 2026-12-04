"""Replay the captured VirtualBox console, BOOT.LOG policy and allocator tests."""
import importlib.util
from pathlib import Path

from vbox_runtime_idle import replay


def load(name):
    source = Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name, source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_boot(root, directory, receipt, log):
    replay(directory, receipt["cpus"])
    level, output = receipt["boot_log_level"], receipt["boot_log_output"]
    boot = load("verify-boot-log")
    boot.verify(log, level, output, physical_oom_dir=directory,
                source_commit=receipt["source_commit"],external_stress=True)
    display = load("verify-console-image")
    display.verify(directory / "display.png", aLevel=level, aOutput=output)
    if receipt["keyboard"]:
        display.verify(directory / "shell-keyboard.png", directory / "shell-before.png",
                       "ps2-ok",level,output)
