"""Recover V271 frame timing from the complete prefix of each returned display record."""

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
from runpy import run_path


here = Path(__file__).resolve().parent
out = here / 'artifacts/v271'
capture = json.loads((out / 'return-capture.json').read_text(encoding='utf-8'))
raw = (out / 'returned-log.txt').read_bytes()
digest = sha256(raw).hexdigest()
assert capture['version'] == 271 and capture['returned_log']['sha256'] == digest
log = raw.decode(errors='replace')

baseline = run_path(str(here / 'review-desktop-metal-v270.py'))
distribution = baseline['distribution']
# The logger can splice another message immediately after skipped. The four layer
# flags occupy one hex digit, so the required prefix ends at that digit.
prefix = baseline['FRAME'].pattern
before = r'skipped=(?P<skipped>[0-9a-f]+)\b'
assert prefix.count(before) == 1
frame = re.compile(prefix.replace(before, r'skipped=(?P<skipped>[0-9a-f])'))
review_frames = baseline['review_frames']
review_frames.__globals__['FRAME'] = frame
timing = review_frames(log)
rows = list(frame.finditer(log))
fields = {key: [] for key in ('pace', 'lock', 'layers')}
phase_pattern = re.compile(r' pace_us=(\d+) lock_us=(\d+) layers_us=(?:(\d+)\r?$)?', re.M)
for row in rows:
    if not (int(row['fresh'], 16) and int(row['generation']) and
            0 < int(row['created']) <= int(row['committed']) <= int(row['ready']) <= int(row['drawn'])):
        continue
    phases = phase_pattern.match(log, row.end())
    if phases:
        for key, value in zip(fields, phases.groups()):
            if value is not None:
                fields[key].append(int(value))
timing.update(
    sample_scope='retained framebuffer records across idle and interaction',
    first_retained_swap=int(rows[0]['swap']) if rows else None,
    last_retained_swap=int(rows[-1]['swap']) if rows else None,
    display_pacing_interval=distribution(fields['pace']),
    display_lock_interval=distribution(fields['lock']),
    display_layers_interval=distribution(fields['layers']),
)

common = run_path(str(here / 'review-desktop-metal-v268.py'))
legacy = common['review_compositor'](log)
pressure = [dict(path=m[1], requested=int(m[2]), used=int(m[3]), limit=int(m[4]),
                 largest=int(m[5]), pending=int(m[6]))
            for m in re.finditer(r'ACE6 DESKTOP BO PRESSURE path=([^ ]+) requested=(\d+) used=(\d+)'
                                 r' limit=(\d+) largest=(\d+) pending=(\d+)', log)]
contacts = Counter(re.findall(r'backboardd\[(\d+):\d+\] \[TouchEvents\] contact \d+ presence:', log))
accelerated = set(re.findall(r'ACE6 DESKTOP GPU FRAME pid=(\d+)', log))
observation = out / 'visual-observation.json'
result = dict(
    version=271,
    returned_log_sha256=digest,
    capture_phase=capture['phase'],
    normal_return=bool(capture.get('normal_return')),
    return_cleanup=bool(capture.get('smp_evidence_pass')),
    timing_prefix_recovered=True,
    frame_timing=timing,
    submit_latency_diagnostic=common['submit_summary'](log, legacy['kernel_submissions']),
    bo_allocation_pressure=pressure,
    accelerated_pids_with_touch_contacts={pid: count for pid, count in contacts.items() if pid in accelerated},
    compositor_crash_pids=[int(m[1]) for m in re.finditer(
        r'com\.apple\.backboardd \[(\d+)\].*?exited due to (?:SIGSEGV|SIGABRT|SIGBUS)', log)],
    device_lost_observed='error = DeviceLost' in log,
    software_rendering_observed='software one will draw' in log,
    visual_observation=json.loads(observation.read_text(encoding='utf-8')) if observation.is_file() else None,
)
report = json.dumps(result, indent=2, ensure_ascii=False) + '\n'
(out / 'desktop-metal-review.json').write_text(report, encoding='utf-8')
