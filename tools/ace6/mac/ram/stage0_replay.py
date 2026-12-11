#!/usr/bin/env python3
"""Run the pinned PLQ110 stage0 Mach-O in a closed Arm64 user-space ABI model.

The host reads the already-inspected APFS as an input file. All guest system
calls are intercepted in memory. No kernel, hardware, disk mount, PID
assignment, auxiliary volume or Apple executable is simulated as a success.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess


ROOT = Path(__file__).resolve().parents[4]
APFS = ROOT/"out/ace6/ram-stage0/ace6-stage0.apfs"
SEVEN = ROOT/"out/ace6/mac-tools/bin/7zz"
ROOT_SHA = "83db952c34935f2bd4c5e5edc6531b110b240d2c8d402e75bfdaa1b23883cceb"
EXEC_SHA = "bb3b04389e487dce789078fa4752a8321fdef99cfef9c3d75d0965e4e2b66c0d"
EXPECTED = "stage0: cannot mount /dev/md1 on /annibale: No such file or directory\n"
BASE, ENTRY = 0x100000000, 0x1000016b4
MAX_STEPS = 100000
SVC = 0xd4001001


def require(value, message):
    if not value:
        raise ValueError(message)


def executable(root=APFS):
    path = Path(root).resolve(strict=True)
    with path.open("rb") as f:
        require(os.fstat(f.fileno()).st_size == 4194304,"wrong APFS size")
        blob=f.read(4194305)
    require(hashlib.sha256(blob).hexdigest()==ROOT_SHA and struct.unpack_from("<4sIQ",blob,32)==(b"NXSB",4096,1024),
            "wrong APFS identity or geometry")
    # Open the already-verified bytes through a pipe. No APFS mount, temporary
    # expansion, host path from the guest, or hash-then-reopen race.
    raw=subprocess.run([str(SEVEN),"x","-so","-si","-tapfs","sbin/launchd"],input=blob,
                       stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12,check=False)
    if raw.returncode != 0:
        # Some 7-Zip builds need seekable APFS. Keep the same descriptor open
        # through exec and recheck its bytes before and after the extraction.
        with path.open("rb") as f:
            require(os.fstat(f.fileno()).st_size == 4194304 and
                    hashlib.sha256(f.read(4194305)).hexdigest()==ROOT_SHA,"APFS changed")
            f.seek(0)
            data=subprocess.check_output([str(SEVEN),"x","-so","-tapfs","/dev/fd/"+str(f.fileno()),"sbin/launchd"],
                                         pass_fds=(f.fileno(),),stderr=subprocess.DEVNULL,timeout=12)
            f.seek(0)
            require(hashlib.sha256(f.read(4194305)).hexdigest()==ROOT_SHA,"APFS changed during extraction")
    else:
        data=raw.stdout
    require(len(data)==34912 and hashlib.sha256(data).hexdigest()==EXEC_SHA,"unexpected /sbin/launchd")
    return data


def parse(data):
    require(isinstance(data,bytes) and len(data)==34912 and hashlib.sha256(data).hexdigest()==EXEC_SHA,
            "only the reviewed project stage0 executable can run")
    magic,cpu,sub,kind,ncmd,size,flags,res=struct.unpack_from("<8I",data)
    require((magic,cpu,sub,kind,ncmd,size,flags,res)==(0xfeedfacf,0x100000c,0,2,9,976,1,0),"unexpected Mach-O header")
    at=32; segments=[]; entry=None; syms={}
    for _ in range(ncmd):
        cmd,n=struct.unpack_from("<II",data,at)
        require(n>=8 and at+n<=32+size,"invalid load command")
        if cmd==0x19:
            name=data[at+8:at+24].rstrip(b"\x00").decode()
            va,vm,off,length,maximum,prot=struct.unpack_from("<4Q2i",data,at+24)
            if name=="__PAGEZERO":
                require((va,vm,length,prot)==(0,BASE,0,0),"unexpected page zero")
            else:
                require(va%0x4000==0 and vm==0x4000 and 0<length<=vm and off+length<=len(data)
                        and maximum==prot and prot in (1,3,5),"invalid program segment")
                segments.append((name,va,vm,off,length,prot))
        elif cmd==5:
            flavor,count=struct.unpack_from("<II",data,at+8)
            require((flavor,count)==(6,68) and n==288,"unexpected thread state")
            entry=struct.unpack_from("<Q",data,at+16+32*8)[0]
        elif cmd==2:
            off,num,strings,ss=struct.unpack_from("<4I",data,at+8)
            require(off+num*16<=len(data) and strings+ss<=len(data),"bad symbols")
            for idx,flags,sec,_,va in struct.iter_unpack("<IBBHQ",data[off:off+num*16]):
                if idx>=ss or not sec or flags&0xe0 or flags&0xe!=0xe: continue
                end=data.find(b"\0",strings+idx,strings+ss)
                require(end>=0,"unterminated symbol")
                syms[data[strings+idx:end].decode()]=va
        else:
            require(cmd in (0x1b,0x2a,0x1d),"dynamic or unknown loader command")
        at+=n
    require(at==32+size and segments==[("__TEXT",BASE,0x4000,0,0x4000,5),
            ("__DATA",BASE+0x4000,0x4000,0x4000,0x4000,3),("__LINKEDIT",BASE+0x8000,0x4000,0x8000,0x860,1)]
            and entry==ENTRY and syms.get("_start")==entry,"reviewed static layout differs")
    require(BASE+0x4000<=syms.get("_errno",0)<BASE+0x8000-4,"missing guest errno")
    for name in ("_main","_mini_syscall","___mini_start","_mount","_printf","_reboot","_write"):
        require(BASE<=syms.get(name,0)<BASE+0x4000,"missing program symbol")
    return segments,entry,syms


def replay(data, initial_console_fd=0):
    import unicorn
    from unicorn import Uc, UcError
    from unicorn import arm64_const as A
    segments,entry,syms=parse(data)
    require(type(initial_console_fd) is int and initial_console_fd in (0,3),"console fd must be 0 or 3")
    machine=Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    for _,va,vm,off,n,prot in segments:
        machine.mem_map(va,vm,prot)
        machine.mem_write(va,data[off:off+n])
    stack,length=0x170000000,0x10000
    machine.mem_map(stack,length,unicorn.UC_PROT_READ|unicorn.UC_PROT_WRITE)
    sp=stack+length-0x200
    machine.mem_write(sp,struct.pack("<5Q",1,sp+64,0,0,0))
    machine.mem_write(sp+64,b"/sbin/launchd\0")
    machine.reg_write(A.UC_ARM64_REG_PSTATE,0)  # EL0t
    require(machine.reg_read(A.UC_ARM64_REG_PSTATE)&15==0,"guest did not select EL0t")
    machine.reg_write(A.UC_ARM64_REG_SP,sp)
    seq=[]; output=bytearray(); marks=[]; samples=[]; done=False; steps=0; errors=[]
    names={syms[name]: name for name in ("_start","___mini_start","_main","_mini_syscall","_mount","_printf","_reboot")}
    marked=set()

    def guest_bytes(ptr,n):
        require(0<=n<=4096,"unbounded guest buffer")
        return bytes(machine.mem_read(ptr,n))

    def string(ptr):
        out=bytearray()
        for i in range(128):
            c=guest_bytes(ptr+i,1)
            if c==b"\0": return out.decode("ascii")
            out.extend(c)
        raise ValueError("unterminated guest text")

    def code(uc,pc,size,_):
        nonlocal steps
        steps+=1
        if steps>=MAX_STEPS or not BASE<=pc<BASE+0x4000 or size!=4:
            errors.append("instruction budget or executable bounds exceeded");uc.emu_stop();return
        if len(samples)<6:
            samples.append({"pc":hex(pc),"instruction_le":guest_bytes(pc,4).hex()})
        if pc in names and pc not in marked:
            marked.add(pc);marks.append({"name":names[pc],"pc":hex(pc),"step":steps})

    def interrupt(uc,exc,_):
        nonlocal done
        try:
            pc=uc.reg_read(A.UC_ARM64_REG_PC); svc_pc=pc-4
            require(exc==2 and BASE<=svc_pc<BASE+0x4000 and struct.unpack("<I",guest_bytes(svc_pc,4))[0]==SVC,
                    "unexpected guest exception or trap")
            no=uc.reg_read(A.UC_ARM64_REG_X16)
            guest_errno=struct.unpack("<I",guest_bytes(syms["_errno"],4))[0]
            x=[uc.reg_read(reg) for reg in (A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X1,A.UC_ARM64_REG_X2,A.UC_ARM64_REG_X3)]
            role=[e["syscall"] for e in seq]
            seqno=len(seq)
            rc,err=0,0
            if no==5 and role==[]:
                name="open"; args=[string(x[0]),x[1],x[2]]
                require(args==["/dev/console",2,0],"unexpected console open");rc=initial_console_fd
            elif no==90 and 1<=seqno<=3 and role==["open"]+["dup2"]*(seqno-1):
                name="dup2"; args=x[:2]
                require(args==[initial_console_fd,seqno-1],"unexpected descriptor duplication");rc=x[1]
            elif no==6 and seqno==4 and initial_console_fd==3:
                name="close";args=[x[0]];require(args==[3],"unexpected descriptor close")
            elif no==167 and role==["open","dup2","dup2","dup2"]+(["close"] if initial_console_fd==3 else []):
                name="mount";args=[string(x[0]),string(x[1]),x[2],string(x[3])]
                require(args==["apfs","/annibale",1,"/dev/md1"],"unexpected mount request");rc,err=2,2
            elif no==4 and "mount" in role and all(n=="write" for n in role[role.index("mount")+1:]):
                name="write";args=[x[0],x[2]]
                require(guest_errno==2 and x[0]==1 and 0<x[2]<=256 and len(output)+x[2]<=256,"unexpected write")
                output.extend(guest_bytes(x[1],x[2]));rc=x[2]
            elif no==55 and "write" in role and bytes(output)==EXPECTED.encode():
                name="reboot";args=[x[0]]
                require(args==[8],"unexpected reboot option");done=True
            else:
                raise ValueError(f"disallowed syscall {no} at step {seqno}")
            rec={"syscall":name,"number":no,"args":args,"svc_pc":hex(svc_pc),"svc_word":hex(SVC),
                 "guest_errno_at_syscall":guest_errno}
            if done:
                rec["host_forwarded"]=False; rec["guest_return"]="not returned (RB_HALT request observed)"
                seq.append(rec);uc.emu_stop();return
            flags=uc.reg_read(A.UC_ARM64_REG_NZCV)
            uc.reg_write(A.UC_ARM64_REG_X0,rc)
            uc.reg_write(A.UC_ARM64_REG_NZCV, (flags & ~(1<<29)) | (int(bool(err))<<29))
            rec.update(modeled_x0=rc,modeled_carry=int(bool(err)),modeled_errno=err,host_forwarded=False)
            seq.append(rec)
        except (ValueError,UnicodeError,UcError,struct.error) as e:
            errors.append(str(e));uc.emu_stop()
    machine.hook_add(unicorn.UC_HOOK_CODE,code)
    machine.hook_add(unicorn.UC_HOOK_INTR,interrupt)
    machine.emu_start(entry,BASE+0x4000,count=MAX_STEPS)
    require(not errors,errors[0] if errors else "unexpected replay condition")
    require(done and set(names)==marked and bytes(output)==EXPECTED.encode(),"guest did not reach the reviewed halt path")
    return dict(profile="isolated PLQ110 stage0 user instruction replay",emulator="Unicorn "+unicorn.__version__,
                root_sha256=ROOT_SHA,first_program_sha256=EXEC_SHA,entry=hex(entry),instructions=steps,
                symbols_reached=marks,initial_instructions=samples,syscalls=seq,guest_stdout=output.decode(),
                assumptions={"initial_console_fd":initial_console_fd,"absent_md1_mount_errno":2,
                             "guest_stack":"argc=1, argv[0]=/sbin/launchd, empty environment"},
                input_read_only=True,executable_is_project_stage0=True,original_apple_launchd=False,
                el0t=True,system_emulation=False,xnu_booted=False,apfs_mounted_by_xnu=False,pid1_created_by_xnu=False,
                device_used=False,guest_syscalls_forwarded=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,default=APFS)
    parser.add_argument("--initial-console-fd",type=int,choices=(0,3),default=0)
    args=parser.parse_args()
    print(json.dumps(replay(executable(args.root),args.initial_console_fd),indent=2))


if __name__=="__main__":
    main()
