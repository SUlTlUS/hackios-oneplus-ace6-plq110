/* SPDX-License-Identifier: MIT
 * The pinned device patch uses these helpers without shipping the header.
 * MPIDRs in the board table retain Aff2 for the two prime cores.
 */
#ifndef ACE6_LOADER_CPU_TOPOLOGY_H
#define ACE6_LOADER_CPU_TOPOLOGY_H

static int
loader_cpu_mpidr(const uint32_t *affinity, int count, int shift, int core, uint64_t *value)
{
	if (!value || count < 1 || count > 8 || core < 0 || core >= count || shift < 0 || shift >= 32)
		return 0;
	*value = affinity ? affinity[core] : (uint64_t)core << shift;
	return *value <= 0xffffff;
}

static int
loader_cpu_index(const uint32_t *affinity, int count, int shift, uint64_t mpidr)
{
	for (int i = 0; i < count && i < 8; i++) {
		uint64_t value;
		if (loader_cpu_mpidr(affinity, count, shift, i, &value) && value == mpidr)
			return i;
	}
	return -1;
}

static int
loader_cpu_topology_valid(const uint32_t *affinity, int count, int shift)
{
	if (count < 1 || count > 8) return 0;
	for (int i = 0; i < count; i++) {
		uint64_t value;
		if (!loader_cpu_mpidr(affinity, count, shift, i, &value) ||
		    loader_cpu_index(affinity, count, shift, value) != i)
			return 0;
	}
	return 1;
}
#endif
