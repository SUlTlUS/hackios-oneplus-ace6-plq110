"""Give independent builds distinct Mu package and output directories."""

import re


def names(checkpoint=False, screen=False, usb=False, tag=""):
    if tag and (not usb or not re.fullmatch(r"[a-z][a-z0-9]{0,15}",tag)):
        raise ValueError("a build tag requires USB logging and 1..16 lowercase letters/digits")
    kind = "UsbLog" if usb else "ScreenTimer" if screen else "EntryTimer" if checkpoint else "AllocationTimer"
    suffix = "_"+tag if tag else ""
    return "PLQ110"+kind+suffix, "ace6"+kind+suffix
