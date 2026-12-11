"""Validate an actual owner's two-line transcription without generating any missing screen text."""
import re
from pathlib import Path
from hardware import read_bounded
from layout import require
from userspace_evidence_os import classify_line


def validate_pid1(text,firmware_id):
    require(isinstance(text,str) and len(text)<=128,'short physical screen transcription required')
    # Accept the line wrap imposed by the panel and uppercase hexadecimal as typed.
    match=re.fullmatch(r'PLQ110 ([A-Fa-f0-9]{16})(?: | *\r?\n *)APFS MD0 PID1 EL0 OPEN',text.strip())
    require(match is not None,'incomplete physical PID1 line')
    seen='PLQ110 '+match[1].lower()+' APFS MD0 PID1 EL0 OPEN'
    return classify_line(seen,firmware_id)


def from_files(owner_text_path,private_run_id_path):
    """Both files are caller-supplied. The expected challenge is never printed."""
    owner=read_bounded(Path(owner_text_path),512).decode('ascii')
    run=read_bounded(Path(private_run_id_path),8)
    return validate_pid1(owner,run)
