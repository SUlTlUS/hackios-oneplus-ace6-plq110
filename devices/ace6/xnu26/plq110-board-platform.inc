/* The native PLQ110 development board, after EFI has relinquished control.
 * All device-tree reads are through XNU. Only the boot CPU gets a driver here.
 * The standard XNU video console and BSD memory-disk driver own their paths. */
extern "C" {
#include <pexpert/device_tree.h>
extern uint64_t loader_stub_slot[4];
void plq110_stage0_keep_screen(void);
__attribute__((noreturn)) void plq110_os_reset_after_display(void);
bool plq110_board_profile(void);
}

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
	static const char *const domains[] = {"chosen", "defaults", "options", "pram", "cpus", "arm-io"};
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
board_single_disk(DTEntry map, uint64_t rd[2])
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
		unsigned bit = strcmp(key, "name") == 0 ? 1U : strcmp(key, "RAMDisk") == 0 ? 2U : 0;
		if (!bit || (seen & bit)) { return false; }
		seen |= bit;
	}
	if (status != kIterationDone || seen != 3 || SecureDTGetProperty(map, "RAMDisk", &p, &n) != kSuccess ||
	    n != 2 * sizeof(uint64_t)) { return false; }
	memcpy(rd, p, n);
	return rd[1] == (4U << 20) && rd[0] >= 0x904000000ULL &&
	       rd[0] <= 0x908000000ULL - rd[1] && !(rd[0] & 0x3fff);
}

extern "C" __attribute__((noinline)) bool
plq110_board_profile(void)
{
	static const char model[] = "OnePlus Ace 6 PLQ110";
	static const char compatible[] = "qcom,sun-mtp\0qcom,sun\0qcom,sunp-mtp\0qcom,sunp\0qcom,mtp";
	static const char args[] = "debug=0x8 rd=md0 cpus=1 bootcpu=0 -v";
	static const uint64_t base = 0x900000000ULL, span = 6ULL << 30;
	static const uint32_t zero = 0;
	DTEntry root, chosen, map, cpus, cpu, other;
	OpaqueDTEntryIterator it;
	uint64_t rd[2];
	const char *cmd = PE_boot_args();
	if (!cmd || strncmp(cmd, args, sizeof(args)) != 0 ||
	    loader_stub_slot[0] != 0x545352444c554e58ULL || loader_stub_slot[1] != 0 ||
	    loader_stub_slot[2] != 0x3153424536514c50ULL || loader_stub_slot[3] != 0x18fc000000ULL ||
	    ml_get_cpu_count() != 1 || ml_get_boot_cpu_number() != 0 ||
	    SecureDTLookupEntry(nullptr, "/", &root) != kSuccess ||
	    !board_property(root, "model", model, sizeof(model)) ||
	    !board_property(root, "compatible", compatible, sizeof(compatible)) ||
	    !board_root_nodes(root) || SecureDTLookupEntry(root, "/chosen", &chosen) != kSuccess ||
	    !board_property(chosen, "dram-base", &base, sizeof(base)) ||
	    !board_property(chosen, "dram-size", &span, sizeof(span)) ||
	    SecureDTLookupEntry(chosen, "memory-map", &map) != kSuccess || !board_single_disk(map, rd) ||
	    ml_vtophys((vm_offset_t)root) != rd[0] + rd[1] ||
	    SecureDTLookupEntry(root, "/cpus", &cpus) != kSuccess ||
	    SecureDTInitEntryIterator(cpus, &it) != kSuccess ||
	    SecureDTIterateEntries(&it, &cpu) != kSuccess ||
	    SecureDTIterateEntries(&it, &other) != kIterationDone) { return false; }
	return board_property(cpu,"name","cpu0",5) && board_property(cpu,"device_type","cpu",4) &&
	       board_property(cpu,"state","running",8) && board_property(cpu,"reg",&zero,sizeof(zero)) &&
	       board_property(cpu,"cpu-id",&zero,sizeof(zero));
}

IOService *
GenericARMPE::probe(IOService *provider, SInt32 *score)
{
	if (!provider || !plq110_board_profile() || !IOPlatformExpert::probe(provider, score)) { return nullptr; }
	return this;
}

bool
GenericARMPE::start(IOService *provider)
{
	if (!provider || !plq110_board_profile() || !super::start(provider)) { return false; }
	OSIterator *it = getChildIterator(gIOServicePlane);
	if (!it) { return false; }
	IOService *cpuNub = nullptr;
	OSObject *obj;
	while ((obj = it->getNextObject()) != nullptr) {
		IOService *nub = OSDynamicCast(IOService, obj);
		if (!nub || GenericARMCPU::cpuNumberOfNub(nub) != 0) { continue; }
		if (cpuNub) { it->release(); return false; }
		cpuNub = nub;
	}
	if (cpuNub) { cpuNub->retain(); }
	it->release();
	if (!cpuNub) { return false; }
	GenericARMCPU *cpu = new GenericARMCPU;
	bool attached = cpu && cpu->init() && cpu->attach(cpuNub);
	if (!attached || !cpu->start(cpuNub)) {
		if (attached) { cpu->detach(cpuNub); }
		OSSafeReleaseNULL(cpu);
		cpuNub->release();
		return false;
	}
	cpuNub->release();
	/* ml_processor_register has registered the only actual CPU. Keep its object
	 * alive as XNU's cpu_id and run the standard boot processor startup. */
	ml_set_max_cpus(1);
	cpu->run();
	registerService();
	IOLog("PLQ110 platform: registered CPU0\n");
	return true;
}
