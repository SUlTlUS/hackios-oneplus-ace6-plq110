"""Classify a transcribed PLQ110 display code. Never fill in a missing digit or identity."""
import hmac
import re

from os_bsd_observation import validate_pid1


def classify(text, run):
    if not isinstance(text,str) or len(text)>256 or not isinstance(run,bytes) or len(run)!=8:
        raise ValueError('short screen transcription and the sealed run required')
    # An exact terminal transcription is necessary. Its physical origin and
    # association with the actual submitted image are verified separately.
    if 'PID1' in text.upper():
        verified=validate_pid1(text,run)
        if verified['kind']!='stage0_first_bsd_syscall' or not verified['challenge_matches']:
            raise ValueError('no matching process observation')
        return dict(kind='pid1_el0_first_open_text',matched_screen_id=True,physical_stage0_proof=False)
    word=text.strip()
    heading=re.fullmatch(r'(?:PLQ110[ \t]+)?([0-9a-fA-F]{16})\s+(.+)',word,re.S|re.I)
    matched=None
    if heading:
        matched=hmac.compare_digest(bytes.fromhex(heading[1]),run)
        if not matched:raise ValueError('screen identifier does not match this run')
        word=heading[2].strip()
    m=re.fullmatch(r'(X?)([EA])[ \t]+([0-9]{2}|[0-9]{4})',word,re.I)
    if m:
        x,ea,digits=m.groups();num=int(digits)
        prop='enabled' if ea.upper()=='E' else 'active'
        if len(digits)==2 and (0 if x else 1)<=num<=31:
            return dict(kind='before_read',register=prop,domain='ESPI' if x else 'SPI',bank=num,
                        matched_screen_id=matched,physical_stage0_proof=False)
        if not x and len(digits)==4 and (32<=num<=1019 or 4096<=num<=5119):
            return dict(kind='nonzero_interrupt_bit',register=prop,domain='SPI' if num<4096 else 'ESPI',
                        intid=num,matched_screen_id=matched,physical_stage0_proof=False)
    reason=re.fullmatch(r'R([0-9]{2})',word,re.I)
    if reason and 1<=int(reason[1])<=20:
        return dict(kind='gic_stop',reason=int(reason[1]),matched_screen_id=matched,physical_stage0_proof=False)
    return dict(kind='unclassified',matched_screen_id=matched,physical_stage0_proof=False)
