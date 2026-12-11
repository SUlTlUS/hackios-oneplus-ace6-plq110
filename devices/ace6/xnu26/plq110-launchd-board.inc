/* The native PLQ110 development board for Step 2 (physical UFS /dev/ufs_darwin + 8-core SMP + Adreno 830 GPU).
 * Accepts the dual-disk RAMDisk + RAMDisk1 geometry and rootdev=md0 boot-args (without autounlock). */
extern "C" {
#include <pexpert/device_tree.h>
#include <pexpert/boot.h>
extern uint64_t loader_stub_slot[4];
void plq110_stage0_keep_screen(void);
__attribute__((noreturn)) void plq110_os_reset_after_display(void);
bool plq110_board_profile(void);
void plq110_ramoops_early_init(void);
void plq110_ramoops_mark(uint32_t stage);
void plq110_ramoops_flush_console(void);
}

void MiniIOSurfaceStart(IOService * provider);
void MiniM2ScalerStart(IOService * provider);
void MiniIOMobileFramebufferStart(IOService * provider);
void MiniAppleARMBacklightStart(IOService * provider);
void MiniAppleKeyStoreStart(void);
void MiniIONetworkStackStart(void);

#ifndef PLQ_STEP2_MD0_PA
#define PLQ_STEP2_MD0_PA 0x905940000ULL
#endif
#ifndef PLQ_STEP2_MD1_PA
#define PLQ_STEP2_MD1_PA 0x905d54000ULL
#endif
#ifndef PLQ_STEP2_MD1_SIZE
#define PLQ_STEP2_MD1_SIZE 0x400000ULL
#endif
#ifndef PLQ_STEP2_TOP_PA
#define PLQ_STEP2_TOP_PA 0x906154000ULL
#endif

static bool
board_property(DTEntry entry, const char *name, const void *expected, size_t length)
{
	const void *p = nullptr;
	unsigned n = 0;
	return SecureDTGetProperty(entry, name, &p, &n) == kSuccess &&
	       n == length && memcmp(p, expected, length) == 0;
}

static bool
board_root_nodes(DTEntry root)
{
	static const char *const domains[] = {"chosen", "defaults", "product", "buttons", "options", "pram", "cpus", "arm-io"};
	OpaqueDTEntryIterator it;
	DTEntry node;
	unsigned seen = 0;
	if (SecureDTInitEntryIterator(root, &it) != kSuccess) { return false; }
	int status;
	while ((status = SecureDTIterateEntries(&it, &node)) == kSuccess) {
		unsigned i = 0;
		for (; i < sizeof(domains)/sizeof(domains[0]); i++) {
			if (board_property(node, "name", domains[i], strlen(domains[i]) + 1)) { break; }
		}
		if (i == sizeof(domains)/sizeof(domains[0]) || (seen & (1U << i))) { return false; }
		seen |= 1U << i;
	}
	return status == kIterationDone && seen == (1U << (sizeof(domains)/sizeof(domains[0]))) - 1U;
}

static bool
board_dual_disk(DTEntry map, uint64_t rd[2])
{
	OpaqueDTPropertyIterator it;
	OpaqueDTEntryIterator children;
	DTEntry node;
	const char *key;
	const void *p;
	unsigned n, seen = 0;
	if (SecureDTInitPropertyIterator(map, &it) != kSuccess ||
	    SecureDTInitEntryIterator(map, &children) != kSuccess ||
	    SecureDTIterateEntries(&children, &node) != kIterationDone) { return false; }
	int status;
	while ((status = SecureDTIterateProperties(&it, &key)) == kSuccess) {
		unsigned bit = strcmp(key, "name") == 0 ? 1U : strcmp(key, "RAMDisk") == 0 ? 2U :
		               strcmp(key, "RAMDisk1") == 0 ? 4U : 0;
		if (!bit || (seen & bit)) { return false; }
		seen |= bit;
	}
	if (status != kIterationDone || seen != 7 || SecureDTGetProperty(map, "RAMDisk", &p, &n) != kSuccess ||
	    n != 2 * sizeof(uint64_t)) { return false; }
	memcpy(rd, p, n);
	static const uint64_t aux[2] = { PLQ_STEP2_MD1_PA, PLQ_STEP2_MD1_SIZE };
	const boot_args *args = static_cast<const boot_args *>(PE_state.bootArgs);
	return rd[0] == PLQ_STEP2_MD0_PA && rd[1] == 0x400000ULL &&
	       board_property(map, "RAMDisk1", aux, sizeof(aux)) &&
	       args && args->topOfKernelData == PLQ_STEP2_TOP_PA;
}

#if PLQ_STEP2_LIVE_USB
static constexpr uint32_t plq110_cpu_affinity[] = {
	0x10100u, 0x10000u, 0x500u, 0x400u, 0x300u, 0x200u, 0x100u
};
#else
static constexpr uint32_t plq110_cpu_affinity[] = {
	0x0u, 0x100u, 0x200u, 0x300u, 0x400u, 0x500u, 0x10000u, 0x10100u
};
#endif
static constexpr unsigned plq110_cpu_count = sizeof(plq110_cpu_affinity) / sizeof(plq110_cpu_affinity[0]);

static bool
board_cpus_plq110(DTEntry cpus)
{
	OpaqueDTEntryIterator it;
	DTEntry cpu;
	unsigned seen = 0;
	if (SecureDTInitEntryIterator(cpus, &it) != kSuccess) { return false; }
	int status;
	while ((status = SecureDTIterateEntries(&it, &cpu)) == kSuccess) {
		unsigned idx = 0;
		for (; idx < plq110_cpu_count; idx++) {
			char cname[5] = { 'c', 'p', 'u', (char)('0' + idx), '\0' };
			if (board_property(cpu, "name", cname, sizeof(cname))) { break; }
		}
		if (idx == plq110_cpu_count || (seen & (1u << idx))) { return false; }
		uint32_t reg = plq110_cpu_affinity[idx], cid = idx;
		const char *st = idx == 0u ? "running" : "waiting";
		if (!board_property(cpu, "device_type", "cpu", 4) ||
		    !board_property(cpu, "state", st, strlen(st) + 1) ||
		    !board_property(cpu, "reg", &reg, sizeof(reg)) ||
		    !board_property(cpu, "cpu-id", &cid, sizeof(cid))) {
			return false;
		}
		seen |= 1u << idx;
	}
	return status == kIterationDone && seen == (1u << plq110_cpu_count) - 1u;
}

extern "C" __attribute__((noinline)) bool
plq110_board_profile(void)
{
	static int8_t cached = -1;
	int8_t cur = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
	if (cur >= 0) {
		return cur != 0;
	}
	static const char board_name[] = "OnePlus Ace 6 PLQ110";
	static const char compatible[] = "qcom,sun-mtp\0qcom,sun\0qcom,sunp-mtp\0qcom,sunp\0qcom,mtp";
	static const char ios_model[] = "iPhone18,3";
	static const char args[] = "debug=0x8 rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus="
#if PLQ_STEP2_LIVE_USB
	    "7"
#else
	    "8"
#endif
	    " bootcpu=0 small_cores_after=0 adreno8=23 adreno8_pause=0 adreno8_fine=0 adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=14 adreno8_secure_preflight=4 gpu_coherent=1 gpu_log=0 metal=1 cpufreq=1 battery=1 fb_dcs=0 fb_flip=2 fb_beat=0 fb_threads=2 fb_hz=120 fb_ca_hz=120 dl_max=1 fbwidth=1272 fbheight=2800 fbpitch=455 touchscreen=1 touch_lat=0 ace6_buttons=1 lowdma=0xa8000000 lowdma_mb=128 pcie=10 pcie_power=1 pcie_sleep_clock=board pcie_smps_hpm=1 pcie_bt_en=1 pcie_aop_pdc=1 pcie_rddm=1 pcie_bdf=bdwlang.elf wifi_mlo=1 wifi_station=1 wifi_hostcap=1 wifi_mac=02:41:4e:4e:00:01 bt=4 -v";
	static const uint64_t base = 0x900000000ULL, span = 6ULL << 30;
	DTEntry root = nullptr, chosen = nullptr, map = nullptr, cpus = nullptr;
	uint64_t rd[2];
	const char *cmd = PE_boot_args();
	uint32_t fail = 0u;
	if (!cmd || strncmp(cmd, args, sizeof(args)) != 0) {
		fail |= 1u << 0;
	}
	if (loader_stub_slot[0] != 0x545352444c554e58ULL || loader_stub_slot[1] != 0 ||
	    loader_stub_slot[2] != 0x3153424536514c50ULL || loader_stub_slot[3] != 0x18fc000000ULL) {
		fail |= 1u << 1;
	}
	if (ml_get_cpu_count() != plq110_cpu_count || ml_get_boot_cpu_number() != 0) {
		fail |= 1u << 2;
	}
	if (SecureDTLookupEntry(nullptr, "/", &root) != kSuccess ||
	    !board_property(root, "plq110-board", board_name, sizeof(board_name)) ||
	    !board_property(root, "plq110-compatible", compatible, sizeof(compatible)) ||
	    !board_property(root, "model", ios_model, sizeof(ios_model)) ||
	    !board_root_nodes(root)) {
		fail |= 1u << 3;
	}
	if (root == nullptr || SecureDTLookupEntry(root, "/chosen", &chosen) != kSuccess ||
	    !board_property(chosen, "dram-base", &base, sizeof(base)) ||
	    !board_property(chosen, "dram-size", &span, sizeof(span))) {
		fail |= 1u << 4;
	}
	if (chosen == nullptr || SecureDTLookupEntry(chosen, "memory-map", &map) != kSuccess ||
	    !board_dual_disk(map, rd) || ml_vtophys((vm_offset_t)root) != rd[0] + rd[1]) {
		fail |= 1u << 5;
	}
	if (root == nullptr || SecureDTLookupEntry(root, "/cpus", &cpus) != kSuccess ||
	    !board_cpus_plq110(cpus)) {
		fail |= 1u << 6;
	}
	if (fail != 0u) {
		IOLog("PLQ110 board_profile reject fail=0x%x cpus=%u boot=%d\n",
		    fail, ml_get_cpu_count(), ml_get_boot_cpu_number());
		plq110_ramoops_mark(0x100u | fail);
	}
	bool ok = (fail == 0u);
	__atomic_store_n(&cached, (int8_t)(ok ? 1 : 0), __ATOMIC_RELEASE);
	return ok;
}

IOService *
GenericARMPE::probe(IOService *provider, SInt32 *score)
{
	plq110_ramoops_mark(1u);
	if (!provider || !plq110_board_profile() || !IOPlatformExpert::probe(provider, score)) { return nullptr; }
	return this;
}

bool
GenericARMPE::start(IOService *provider)
{
	if (!provider || !plq110_board_profile() || !super::start(provider)) { return false; }
	plq110_ramoops_mark(2u);
	psci_smp_init();

	static GenericARMCPU *cpus[MAX_CPUS];
	unsigned int count = 0;
	OSIterator *it = getChildIterator(gIOServicePlane);
	if (!it) { return false; }
	OSObject *obj;
	while ((obj = it->getNextObject()) != nullptr) {
		IOService *nub = OSDynamicCast(IOService, obj);
		int number = nub ? GenericARMCPU::cpuNumberOfNub(nub) : -1;
		if (number < 0 || number >= MAX_CPUS || cpus[number] != nullptr) { continue; }
		GenericARMCPU *cpu = new GenericARMCPU;
		if (cpu != nullptr && cpu->init() && cpu->attach(nub)) {
			if (cpu->start(nub)) {
				cpus[number] = cpu;
				count++;
				continue;
			}
			cpu->detach(nub);
		}
		if (cpu != nullptr) {
			cpu->release();
		}
	}
	it->release();
	if (cpus[master_cpu] == nullptr || count != plq110_cpu_count) {
		IOLog("PLQ110 start reject count=%u master=%d\n", count, cpus[master_cpu] != nullptr);
		plq110_ramoops_mark(0x30u + count);
		return false;
	}

	plq110_ramoops_mark(3u);
	ml_set_max_cpus(count);
	uint32_t later = 0;
	PE_parse_boot_argn("small_cores_after", &later, sizeof(later));
	cpus[master_cpu]->run();
	plq110_ramoops_mark(4u);
	for (unsigned int number = 0; number < MAX_CPUS; number++) {
		if (cpus[number] != nullptr && number != (unsigned int)master_cpu) {
			if (later != 0 && ml_get_topology_info()->cpus[number].l2_access_penalty != 0) {
				continue;
			}
			plq110_ramoops_mark(10u + number);
			cpus[number]->run();
			plq110_ramoops_mark(20u + number);
		}
	}
	if (later != 0) {
		static thread_call_t later_call;
		uint64_t deadline;
		later_call = thread_call_allocate([](thread_call_param_t, thread_call_param_t) {
			for (unsigned int number = 0; number < MAX_CPUS; number++) {
				if (cpus[number] != nullptr && ml_get_topology_info()->cpus[number].l2_access_penalty != 0) {
					cpus[number]->run();
				}
			}
			IOLog("GenericARMPE: slower cores started: %u processors running\n", processor_avail_count);
		}, nullptr);
		clock_interval_to_deadline(later, NSEC_PER_SEC, &deadline);
		thread_call_enter_delayed(later_call, deadline);
	}

	publishWifiAddress();
	publishHapticsNode(provider);
	registerService();
	MiniIOSurfaceStart(this);
	MiniM2ScalerStart(this);
	MiniIOMobileFramebufferStart(this);
	MiniAppleARMBacklightStart(this);
	MiniAppleKeyStoreStart();
	MiniIONetworkStackStart();
	IOLog("PLQ110 platform: %u of %u processors running\n", processor_avail_count, count);
	plq110_ramoops_mark(30u);
	return true;
}
