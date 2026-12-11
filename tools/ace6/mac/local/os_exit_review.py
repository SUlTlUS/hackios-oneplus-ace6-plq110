"""Tie the post-EFI08 child, linked XNU and actual DXE exit reviews to the final pair."""
import json
import os_child_replay as replay
import os_package as pkg
from layout import require


def reviewed(pin, profile, last_pin):
    core=pkg.D/'mac-build'/('os-core-'+pin.core_tag)
    def proof(path,sha):
        return json.loads(pkg.take(path,64<<10,sha))
    e=proof(core/'ebs-replay.json','49b325b5f1080b40e621b5694aee02473fab7af3d0fa7f5d15a628a62e9ab5d1')
    d=proof(core/'display-replay.json','484cb4add5768eefd55439b5d60a15ae6d0288238eb704a800417eca9d002b39')
    require(d['core_sha256']==e['core_sha256']==pin.core_sha256 and d['rebased_pe_two_markers_and_fail_closed']
            and d['same_par_after_each'] and e['actual_linked_ebs'] and e['original_par_restored']
            and e['bad_map_key_then_good_retry'] and e['gic_writes']==0 and not (d['on_device'] or e['hardware_access']),
            'linked exit or DXE display evidence missing')
    c=proof(pkg.D/'mac-build/exit-trace-3g5ro3Sr/combo.json',
            '5a92e4c43e7fb153ebbf2e322cc00a64e7bb2f25ddd7a2030b3bd24bc9f0e27e')
    require(c['child_sha256']==profile['efi_sha256'] and c['core_sha256']==pin.core_sha256
            and c['actual_firmware_service_pointers'] and c['two_runtime_hob_ranges_4k_qualified']
            and c['unknown_real_listener_queue'] and not c['physical_device_access'] and set(c['cases'])==
            {'ok','low','high','both','core-guard','ppi','stale-once','stale-all','stale-high','bad-runtime',
             'post-mask','bad-screen'},'wrong combined child and DXE execution')
    k=proof(pkg.D/'mac-build/board-progress-uc5mg0ac/backup-check.json',
            '5dbd97621b1d9f7474382f653963850044fbef6e479a000f1b97dc153e84dd3e')
    require((profile['kernel_sha256'],profile['efi_sha256'],profile['carrier_sha256'],profile['tree_sha256'])==
            (k['kernel_sha256'],replay.TRACE_CHILD,replay.TRACE_XNUP,replay.TRACE_TREE)
            and k['stage0_evidence_unchanged'] and not (k['actual_root'] or k['actual_pid1']),'wrong XNU/child evidence')
    prior=json.loads(pkg.take(last_pin.pair/'profile.json',8192,last_pin.profile_sha256))
    require(prior['public_run_id']!=profile['public_run_id'],'previous physical challenge reused')
    for case,sha in (
        ('handoff','99e7d77c7da94ed0977666fac02a3fbd3f5d1de957392a85aa2a14507f782aa0'),
        ('stale-key','52b9f55f920f4cc37dec6cdb311156e7a0de954bad888003b91a75bb00360108'),
        ('bad-final-owner','d19d712dceca86d8c47c597533cbe5b9f2f1845dc40611cc7b01a40b44309b76'),
    ):
        v=proof(pin.pair.parent/('child-'+case+'.json'),sha)
        require(v['case']==case and v['efi_sha256']==profile['efi_sha256'] and v['carrier_sha256']==profile['carrier_sha256']
                and v['reached_kernel_entry']==(case!='bad-final-owner') and v['model_pixel_writes']>0
                and not (v['physical_hardware'] or v['userspace_observed']),'wrong child execution evidence')
    for case,draw,last,sha in (
        ('partial',True,0xb5,'4e197e2105656e18ad224dba920a752aca8b788bf843820e901d75bc9414fa5d'),
        ('denied-display',False,0x30,'6f00913c131096aaa4e6438889735bf2c0b68c450906d6255688b68c3f11f010'),
        ('bad-owner',False,None,'a4e61d487d8cb661c5ab2783672b8de78bab1ac818f6c188a5610e2b93ca0d36'),
        ('bad-root',False,None,'2c73163c6eba4e2646c02c2e175b531ec86701ff6c64bb5db3b414efa2862318')
    ):
        v=proof(pin.pair.parent/('child-'+case+'.json'),sha)
        require(v['case']==case and v['efi_sha256']==profile['efi_sha256'] and v['carrier_sha256']==profile['carrier_sha256']
                and v['reached_kernel_entry']==(case=='denied-display') and v['standard_reset_requested']==(case=='partial')
                and bool(v['model_pixel_writes'])==draw and (v['actual_trace_stages'] or [None])[-1]==last,
                'wrong failed or invisible child evidence')
