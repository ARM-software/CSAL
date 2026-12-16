/*
  Coresight Access Library - common internal functions

  Copyright (C) ARM Limited, 2014-2016. All rights reserved.

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
*/

#include "cs_access_cmnfns.h"

/* Declare the global library information structure */
struct cs_global G;

/* iterations for waiting for bits */
static int wait_iterations = 32;

#ifdef DIAG

#define diagfd (G.diag_fd ? G.diag_fd : stderr)

/*
  Write a diagnostic message.

  A recognizable prefix can be added by prefixing the format string with "!".

  Caller is expected to supply newline.
*/

void cs_diagf(char const *s, ...)
{
    va_list args;
    va_start(args, s);
    if (s[0] == '!') {
        fprintf(diagfd, "** csaccess: ");
        ++s;
    }
    vfprintf(diagfd, s, args);
    va_end(args);
    fflush(diagfd);
}
#else
void cs_diagf(char const *, ...)
{
}
#endif /* DIAG */

int cs_device_is_non_mmio(struct cs_device *d)
{
    return d->phys_addr == CS_NO_PHYS_ADDR;
}

int cs_device_is_funnel(struct cs_device *d)
{
    return d->n_in_ports > 1;
}

int cs_device_is_replicator(struct cs_device *d)
{
    return (d->devclass & CS_DEVCLASS_LINK) != 0 && d->n_out_ports > 1;
}

char const *cs_device_type_name(struct cs_device *d)
{
    switch (d->type) {
    case DEV_ETM:
        return "ETM";
    case DEV_ITM:
        return "ITM";
    case DEV_STM:
        return "STM";
    case DEV_FUNNEL:
        return "funnel";
    case DEV_REPLICATOR:
        return "replicator";
    case DEV_ETF:
        return "ETF";
    case DEV_ETB:
        return "ETB";
    case DEV_TPIU:
        return "TPIU";
    case DEV_SWO:
        return "SWO";
    case DEV_CTI:
        return "CTI";
    case DEV_CPU_DEBUG:
        return "CPU";
    case DEV_CPU_PMU:
        return "CPU-PMU";
    case DEV_TS:
        return "TS";
    default:
        return "?";
    }
}


int cs_report_error(char const *fmt, ...)
{
    va_list args;
    char err_mesg[100];
    ++G.n_api_errors;
    va_start(args, fmt);
    vsnprintf(err_mesg, sizeof err_mesg, fmt, args);
    va_end(args);
#ifdef UNIX_KERNEL
    printk("** csaccess: %s\n", err_mesg);
#else
    fprintf(diagfd, "** csaccess: ERROR: %s\n", err_mesg);
#endif
#ifndef UNIX_KERNEL
    fflush(diagfd);
#endif
    return -1;
}

int cs_report_device_error_quiet(struct cs_device *d, int quiet, char const *fmt, ...)
{
    va_list args;
    char err_mesg[100];
    d->sticky_errors |= CS_DEVICE_ERROR_API;
    ++d->n_api_errors;
    ++G.n_api_errors;
    if (quiet || d->diag_quiet) {
        return -1;
    }
    va_start(args, fmt);
    vsnprintf(err_mesg, sizeof err_mesg, fmt, args);
    va_end(args);
#ifdef UNIX_KERNEL
    printk("** csaccess(%" CS_PHYSFMT "): %s\n", d->phys_addr, err_mesg);
#else
    fprintf(diagfd, "** csaccess(%" CS_PHYSFMT "): ERROR: %s\n",
            d->phys_addr, err_mesg);
#endif
#ifndef UNIX_KERNEL
    fflush(diagfd);
#endif
    return -1;
}


/*
 * Initialize a device object.
 */
int cs_device_init(struct cs_device *d, cs_physaddr_t addr)
{
    memset(d, 0, sizeof(struct cs_device));
    d->glob = &G; /* Back-pointer to global state */
    /* N.b. phys addr may be CS_NO_PHYS_ADDR, e.g. for non-programmable replicators */
    d->phys_addr = addr;
    d->affine_cpu = CS_CPU_UNKNOWN;
    d->power_domain = G.power_domain_default;
#ifdef DIAG
    d->diag_tracing = G.diag_tracing_default;
#endif /* DIAG */
#ifdef CSAL_MEMAP
    if (addr != CS_NO_PHYS_ADDR) {
#ifdef LPAE
        if (G.memap_default && !DEV(G.memap_default)->v.memap.memap_LPAE && addr >= 0x100000000) {
            cs_report_error("device out of range for non-LA MEM-AP");
            return -1;
        }
#endif /* LPAE */
        d->memap = G.memap_default;
    }
#endif /* CSAL_MEMAP */
    return 0;
}


/*
 * Create a new device object at a given physical address,
 * and insert it into the global list.
 * This routine does not access the device in any way.
 */
struct cs_device *cs_device_new(cs_physaddr_t addr,
                                void volatile *local_addr)
{
    struct cs_device *d =
            (struct cs_device *)malloc(sizeof(struct cs_device));
    if (d == NULL) {
        cs_report_error("can't allocate device object");
        return NULL;
    }
    int rc;
    rc = cs_device_init(d, addr);
    if (rc < 0) {
        free(d);
        return NULL;
    }
    d->local_addr = (unsigned char volatile *)local_addr;
    d->next = G.device_top;
    G.device_top = d;
    ++G.n_devices;
    return d;
}


/*
 * Return the local address of a register that can be directly polled.
 * Return NULL if this is not possible, e.g. if the device is accessed
 * indirectly. This is intended for performance-sensitive use only,
 * e.g. reading out from an ETB, and even then it probably doesn't
 * gain much given that APB accesses are typically slow.
 *
 * This is not used with MEM-AP and/or devmemd.
 */
int cs_check_register_quiet(struct cs_device *d, unsigned int off,
                             unsigned int width, int quiet)
{
    if (d == NULL) {
        return cs_report_error("invalid device descriptor");
    }
    if ((off & (width - 1)) != 0 || off > 4096 - width) {
        d->sticky_errors |= CS_DEVICE_ERROR_ARGUMENT;
        return cs_report_device_error_quiet(d, quiet, "invalid register offset %X", off);
    }
    return 0;
}

int cs_check_register(struct cs_device *d, unsigned int off,
                             unsigned int width)
{
    return cs_check_register_quiet(d, off, width, 0);
}

#ifndef USE_DEVMEMD
static int cs_check_mapping_quiet(struct cs_device *d, int quiet)
{
    if (d->local_addr == NULL) {
        d->sticky_errors |= CS_DEVICE_ERROR_MAPPING;
        return cs_report_device_error_quiet(d, quiet, "device has no local mapping");
    }
    return 0;
}
#endif

uint32_t volatile *_cs_get_register_address32(struct cs_device *d,
                                            unsigned int off)
{
    if (cs_check_register(d, off, 4) < 0) {
        return NULL;
    }
#ifdef CSAL_MEMAP
    /* If this device is accessed via a MEM-AP, its registers aren't directly
       accessible in our address space. Now, if we were guaranteed to be polling
       only this register, we could set up the MEM-AP's TAR and return the
       address of the relevant data-transfer register, but that relies on the
       caller not doing any other register accesses that might change the TAR.
       It seems safer not to support direct access. */
    if (d->memap) {
        return NULL;
    }
#endif
#ifndef USE_DEVMEMD
    if (cs_check_mapping_quiet(d, 0) < 0) {
        return NULL;
    }
    return (uint32_t volatile *)(d->local_addr + off);
#else
    (void)off;
    (void)d;     /* No direct access to registers when using devmemd */
    return NULL; /* Caller must fall back to _cs_read32/_cs_write32 */
#endif
}


int _cs_read32_ex(struct cs_device *d, unsigned int off, uint32_t *value,
               unsigned int flags)
{
    uint32_t data;
    *value = 0;
    if (cs_check_register_quiet(d, off, 4, flags & CS_ACCESS_QUIET) < 0) {
        return -1;
    }
#ifdef CSAL_MEMAP
    if (d->memap) {
        unsigned int inherited = flags | (d->diag_quiet ? CS_ACCESS_QUIET : CS_ACCESS_DEFAULT);
        if (_cs_memap_read32((struct cs_device *)d->memap, d->phys_addr + off, &data, inherited) < 0) {
            return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET,
                                                "MEM-AP read failed");
        }
        goto done;
    }
#endif
#ifndef USE_DEVMEMD
    if (cs_check_mapping_quiet(d, flags & CS_ACCESS_QUIET) < 0) {
        return -1;
    }
    data = *(uint32_t volatile const *)(d->local_addr + off);
#else
    if (devmemd_read32_checked(d->phys_addr + off, &data) < 0) {
        return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET,
                                            "devmemd read failed");
    }
#endif
#ifdef CSAL_MEMAP
done:
#endif
    if (DTRACE(d) >= DIAG_TRACE_REGISTERS) {
        cs_device_diagf_quiet(d, flags & CS_ACCESS_QUIET,
                             "!%" CS_PHYSFMT ": read %03X = %08" PRIX32 "\n",
                             d->phys_addr, off, data);
    }
    *value = data;
    return 0;
}

int _cs_write32_ex(struct cs_device *d, unsigned int off, uint32_t data,
               unsigned int flags)
{
    if (cs_check_register_quiet(d, off, 4, flags & CS_ACCESS_QUIET) < 0) {
        return -1;
    }
    if (DTRACE(d) >= DIAG_TRACE_REGISTERS) {
        cs_device_diagf_quiet(d, flags & CS_ACCESS_QUIET,
                             "!%" CS_PHYSFMT ": write %03X = %08" PRIX32 "\n",
                             d->phys_addr, off, data);
    }
    if (DCHECK(d) && off != CS_LAR && !d->is_unlocked) {
        cs_device_diagf_quiet(d, flags & CS_ACCESS_QUIET,
                             "!%" CS_PHYSFMT ": write to %03X when locked\n",
                             d->phys_addr, off);
    }
#ifdef CSAL_MEMAP
    if (d->memap) {
        unsigned int inherited = flags | (d->diag_quiet ? CS_ACCESS_QUIET : CS_ACCESS_DEFAULT);
        if (_cs_memap_write32((struct cs_device *)d->memap, d->phys_addr + off, data, inherited | CS_ACCESS_WO) < 0) {
            return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET,
                                                "MEM-AP write failed");
        }
        goto done;
    }
#endif
#ifndef USE_DEVMEMD
    if (cs_check_mapping_quiet(d, flags & CS_ACCESS_QUIET) < 0) {
        return -1;
    }
    *(uint32_t volatile *)(d->local_addr + off) = data;
#else
    if (devmemd_write32(d->phys_addr + off, data) < 0) {
        return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET,
                                            "devmemd write failed");
    }
#endif
#ifdef CSAL_MEMAP
done:
#endif
    if (!(flags & CS_ACCESS_WO) &&
        ((flags & CS_ACCESS_CHECKED) || DCHECK(d))) {
        uint32_t actual;
        if (_cs_read32_ex(d, off, &actual, flags) < 0) {
            return -1;
        }
        if (actual != data) {
            d->sticky_errors |= CS_DEVICE_ERROR_READBACK;
            cs_device_diagf_quiet(d, flags & CS_ACCESS_QUIET,
                                 "!%" CS_PHYSFMT ": write %03X = %08" PRIX32
                                 " now %08" PRIX32 "\n",
                                 d->phys_addr, off, data, actual);
            return -1;
        }
    }
    return 0;
}

int _cs_read64_ex(struct cs_device *d, unsigned int off, uint64_t *value,
               unsigned int flags)
{
    uint64_t data;
    *value = 0;
    if (cs_check_register_quiet(d, off, 8, flags & CS_ACCESS_QUIET) < 0) {
        return -1;
    }
#ifdef CSAL_MEMAP
    if (d->memap) {
        unsigned int inherited = flags | (d->diag_quiet ? CS_ACCESS_QUIET : CS_ACCESS_DEFAULT);
        if (_cs_memap_read64((struct cs_device *)d->memap, d->phys_addr + off, &data, inherited) < 0) {
            return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET,
                                                "MEM-AP read failed");
        }
        goto done;
    }
#endif
#ifndef USE_DEVMEMD
    if (cs_check_mapping_quiet(d, flags & CS_ACCESS_QUIET) < 0) {
        return -1;
    }
    data = *(uint64_t volatile const *)(d->local_addr + off);
#else
    if (devmemd_read64_checked(d->phys_addr + off, &data) < 0) {
        return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET,
                                            "devmemd read failed");
    }
#endif
#ifdef CSAL_MEMAP
done:
#endif
    if (DTRACE(d) >= DIAG_TRACE_REGISTERS) {
        cs_device_diagf_quiet(d, flags & CS_ACCESS_QUIET,
                             "!%" CS_PHYSFMT ": read %03X = %016" PRIX64 "\n",
                             d->phys_addr, off, data);
    }
    *value = data;
    return 0;
}

int _cs_write64_ex(struct cs_device *d, unsigned int off, uint64_t data,
               unsigned int flags)
{
    if (cs_check_register_quiet(d, off, 8, flags & CS_ACCESS_QUIET) < 0) {
        return -1;
    }
    if (DTRACE(d) >= DIAG_TRACE_REGISTERS) {
        cs_device_diagf_quiet(d, flags & CS_ACCESS_QUIET,
                             "!%" CS_PHYSFMT ": write %03X = %016" PRIX64 "\n",
                             d->phys_addr, off, data);
    }
    if (DCHECK(d) && off != CS_LAR && !d->is_unlocked) {
        cs_device_diagf_quiet(d, flags & CS_ACCESS_QUIET,
                             "!%" CS_PHYSFMT ": write to %03X when locked\n",
                             d->phys_addr, off);
    }
#ifdef CSAL_MEMAP
    if (d->memap) {
        unsigned int inherited = flags | (d->diag_quiet ? CS_ACCESS_QUIET : CS_ACCESS_DEFAULT);
        if (_cs_memap_write64((struct cs_device *)d->memap, d->phys_addr + off, data, inherited | CS_ACCESS_WO) < 0) {
            return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET,
                                                "MEM-AP write failed");
        }
        goto done;
    }
#endif
#ifndef USE_DEVMEMD
    if (cs_check_mapping_quiet(d, flags & CS_ACCESS_QUIET) < 0) {
        return -1;
    }
    *(uint64_t volatile *)(d->local_addr + off) = data;
#else
    if (devmemd_write64(d->phys_addr + off, data) < 0) {
        return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET,
                                            "devmemd write failed");
    }
#endif
#ifdef CSAL_MEMAP
done:
#endif
    if (!(flags & CS_ACCESS_WO) &&
        ((flags & CS_ACCESS_CHECKED) || DCHECK(d))) {
        uint64_t actual;
        if (_cs_read64_ex(d, off, &actual, flags) < 0) {
            return -1;
        }
        if (actual != data) {
            d->sticky_errors |= CS_DEVICE_ERROR_READBACK;
            cs_device_diagf_quiet(d, flags & CS_ACCESS_QUIET,
                                 "!%" CS_PHYSFMT ": write %03X = %016" PRIX64
                                 " now %016" PRIX64 "\n",
                                 d->phys_addr, off, data, actual);
            return -1;
        }
    }
    return 0;
}

uint32_t _cs_read32(struct cs_device *d, unsigned int off)
{
    uint32_t value;
    _cs_read32_ex(d, off, &value, CS_ACCESS_DEFAULT);
    return value;
}

int _cs_write32(struct cs_device *d, unsigned int off, uint32_t data)
{
    return _cs_write32_ex(d, off, data, CS_ACCESS_DEFAULT);
}

int _cs_write32_wo(struct cs_device *d, unsigned int off, uint32_t data)
{
    return _cs_write32_ex(d, off, data, CS_ACCESS_WO);
}

uint64_t _cs_read64(struct cs_device *d, unsigned int off)
{
    uint64_t value;
    _cs_read64_ex(d, off, &value, CS_ACCESS_DEFAULT);
    return value;
}

int _cs_write64(struct cs_device *d, unsigned int off, uint64_t data)
{
    return _cs_write64_ex(d, off, data, CS_ACCESS_DEFAULT);
}

int _cs_write64_wo(struct cs_device *d, unsigned int off, uint64_t data)
{
    return _cs_write64_ex(d, off, data, CS_ACCESS_WO);
}

int _cs_set32_mask(struct cs_device *d, unsigned int off,
                 uint32_t mask, uint32_t data)
{
    uint32_t nword;
    /* Check caller is not trying to set any bits outside their mask */
    if ((data & ~mask) != 0) {
        d->sticky_errors |= CS_DEVICE_ERROR_ARGUMENT;
        return cs_report_device_error(d, "data exceeds register mask");
    }
    uint32_t word;
    if (_cs_read32_ex(d, off, &word, CS_ACCESS_DEFAULT) < 0) {
        return -1;
    }
    nword = (word & ~mask) | data;
    if (G.force_writes || nword != word) {
        return _cs_write32(d, off, nword);
    } else {
        if (DTRACE(d)) {
            cs_device_diagf(d, "!%" CS_PHYSFMT
                  ": bit set %03X.%08X := %08X suppressed\n",
                  d->phys_addr,
                  off, mask, data);
        }
        return 0; /* No change needed */
    }
}

int _cs_write32_mask(struct cs_device *d, unsigned int off,
                     uint32_t mask, uint32_t data)
{
    uint32_t nword;
    uint32_t word;
    if (_cs_read32_ex(d, off, &word, CS_ACCESS_DEFAULT) < 0) {
        return -1;
    }
    nword = (word & ~mask) | (data & mask);
    return _cs_write32(d, off, nword);
}

int _cs_set32_bit(struct cs_device *d, unsigned int off, uint32_t mask,
                int value)
{
    return _cs_set32_mask(d, off, mask, value ? mask : 0);
}

int _cs_set32(struct cs_device *d, unsigned int off, uint32_t bits)
{
    return _cs_set32_mask(d, off, bits, bits);
}

int _cs_set32_wo(struct cs_device *d, unsigned int off, uint32_t bits)
{
    uint32_t word;
    if (_cs_read32_ex(d, off, &word, CS_ACCESS_DEFAULT) < 0) {
        return -1;
    }
    return _cs_write32_wo(d, off, word | bits);
}

int _cs_clear32(struct cs_device *d, unsigned int off, uint32_t bits)
{
    return _cs_set32_mask(d, off, bits, 0);
}

int _cs_isset32(struct cs_device *d, unsigned int off, uint32_t bits)
{
    return (_cs_read32(d, off) & bits) == bits;
}

int _cs_wait32(struct cs_device *d, unsigned int off, uint32_t bits)
{
    return _cs_waitbits32(d, off, bits, CS_REG_WAITBITS_ALL_1, 0, NULL);
}

int _cs_waitnot32(struct cs_device *d, unsigned int off, uint32_t bits)
{
    return _cs_waitbits32(d, off, bits, CS_REG_WAITBITS_ALL_0, 0, NULL);
}

void _cs_set_wait_iterations(int iterations)
{
    wait_iterations = iterations;
}

int _cs_waitbits32(struct cs_device *d, unsigned int off, uint32_t bits,
                 cs_reg_waitbits_op_t operation, uint32_t pattern,
                 uint32_t *p_last_val)
{
    uint32_t regval = 0;
    int ret = -1, i;

    static char const *const err_msgs[] = {
            "waitbits(CS_REG_WAITBITS_ALL_1): all bits %03X.%08X failed to be set\n",
            "waitbits(CS_REG_WAITBITS_ANY_1): none of bits %03X.%08X set\n",
            "waitbits(CS_REG_WAITBITS_ALL_0): all bits %03X.%08X failed to clear\n",
            "waitbits(CS_REG_WAITBITS_ANY_0): none of bits %03X.%08X cleared\n",
            "waitbits(CS_REG_WAITBITS_PTTRN): bits %03X.%08X failed to match pattern %08X\n"};

    if (operation < CS_REG_WAITBITS_ALL_1 || operation >= CS_REG_WAITBITS_END) {
        d->sticky_errors |= CS_DEVICE_ERROR_ARGUMENT;
        return cs_report_device_error(d, "invalid wait operation");
    }
    for (i = 0; i < wait_iterations; ++i) {
        if (_cs_read32_ex(d, off, &regval, CS_ACCESS_DEFAULT) < 0) {
            return -1;
        }
        switch (operation) {
        case CS_REG_WAITBITS_ALL_1:
            if ((regval & bits) == bits) {
                if (DTRACE(d)) {
                    cs_device_diagf(d, "!%" CS_PHYSFMT
                          ": bits %03X.%08" PRIX32 " set after %d iterations\n",
                          d->phys_addr, off, bits, i);
                }
                ret = 0;
            }
            break;

        case CS_REG_WAITBITS_ANY_1:
            /* any bits set */
            if ((regval & bits) != 0) {
                if (DTRACE(d)) {
                    cs_device_diagf(d, "!%" CS_PHYSFMT
                          ": bits %03X.%08" PRIX32 " any set after %d iterations\n",
                          d->phys_addr, off, bits, i);
                }
                ret = 0;
            }
            break;

        case CS_REG_WAITBITS_ALL_0:
            /* all bits clear */
            if ((regval & bits) == 0) {
                if (DTRACE(d)) {
                    cs_device_diagf(d, "!%" CS_PHYSFMT
                          ": bits %03X.%08" PRIX32 " clear after %d iterations\n",
                          d->phys_addr, off, bits, i);
                }
                ret = 0;
            }
            break;

        case CS_REG_WAITBITS_ANY_0:
            /* any bits clear */
            if ((regval & bits) != bits) {
                if (DTRACE(d)) {
                    cs_device_diagf(d, "!%" CS_PHYSFMT
                          ": bits %03X.%08" PRIX32 " any clear after %d iterations\n",
                          d->phys_addr, off, bits, i);
                }
                ret = 0;
            }
            break;

        case CS_REG_WAITBITS_PTTRN:
            /* bits under mask match a pattern */
            if ((regval & bits) == (pattern & bits)) {
                if (DTRACE(d)) {
                    cs_device_diagf(d, "!%" CS_PHYSFMT
                          ": bits %03X.%08" PRIX32 " matched pattern %08" PRIX32 " after %d iterations\n",
                          d->phys_addr, off, bits, pattern, i);
                }
                ret = 0;
            }
            break;

        default:
            return cs_report_device_error(d, "invalid wait operation");
        }

        if (ret == 0) {
            break;
        }
    }

    /* return last value if required */
    if (p_last_val) {
        *p_last_val = regval;
    }

    /* if we didn't find a match need to report this */
    if (ret != 0) {
        d->sticky_errors |= CS_DEVICE_ERROR_TIMEOUT;
        if (operation == CS_REG_WAITBITS_PTTRN) {
            cs_report_device_error(d, err_msgs[operation - 1], off, bits,
                                   pattern);
        } else {
            cs_report_device_error(d, err_msgs[operation - 1], off, bits);
        }
    }
    return ret;
}

int _cs_claim_tag(struct cs_device *d, uint32_t bit)
{
    return _cs_write32_wo(d, CS_CLAIMSET, bit);
}

int _cs_unclaim_tag(struct cs_device *d, uint32_t bit)
{
    return _cs_write32_wo(d, CS_CLAIMCLR, bit);
}

/*
  To read the current settings of the claim bits, use the CLAIMCLR register.
  (Reading the CLAIMSET register indicates which claim bits are implemented.)
*/
int _cs_isclaimed_tag(struct cs_device *d, uint32_t bit)
{
    return _cs_isset32(d, CS_CLAIMCLR, bit);
}


/* Return true if a device is unlocked (where the lock is implemented) */
int _cs_isunlocked(struct cs_device *d)
{
    return (_cs_read32(d, CS_LSR) & (CS_LSR_SLI | CS_LSR_SLK)) == CS_LSR_SLI;
}


int _cs_is_lockable(struct cs_device *d)
{
    return !d->is_permanently_unlocked;
}


int _cs_unlock_ex(struct cs_device *d, unsigned int flags)
{
    if (!d->is_unlocked) {
        if (_cs_write32_ex(d, CS_LAR, CS_KEY, flags | CS_ACCESS_WO) < 0) {
            return -1;
        }
        d->is_unlocked = 1;
    }
    if ((flags & CS_ACCESS_CHECKED) || DCHECK(d)) {
        uint32_t lsr;
        if (_cs_read32_ex(d, CS_LSR, &lsr, flags) < 0) {
            return -1;
        }
        if ((lsr & 3) == 3) {
            d->sticky_errors |= CS_DEVICE_ERROR_LOCK;
            /* Implemented (bit 0) and still locked (bit 1) */
            cs_device_diagf_quiet(d, flags & CS_ACCESS_QUIET,
                                 "!%" CS_PHYSFMT ": after unlock, LSR=%08" PRIX32 "\n",
                                 d->phys_addr, lsr);
            return -1;
        }
    }
    return 0;
}

int _cs_unlock(struct cs_device *d)
{
    return _cs_unlock_ex(d, CS_ACCESS_DEFAULT);
}

int _cs_lock(struct cs_device *d)
{
    if (d->is_permanently_unlocked) {
        return -1;
    }
    if (d->is_unlocked) {
        _cs_write32_wo(d, CS_LAR, 0);
        d->is_unlocked = 0;
    }
    if (DCHECK(d)) {
        uint32_t lsr = _cs_read32(d, CS_LSR);
        if ((lsr & (CS_LSR_SLI | CS_LSR_SLK)) == CS_LSR_SLI) {
            d->sticky_errors |= CS_DEVICE_ERROR_LOCK;
            /* Implemented (bit 0) but not locked (bit 1) */
            cs_device_diagf(d, "!%" CS_PHYSFMT ": after lock, LSR=%08" PRIX32 "\n",
                  d->phys_addr, lsr);
            return -1;
        }
    }
    return 0;
}

/* end of cs_access_cmnfns.c */
