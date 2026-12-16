/*
  Coresight Access Library - API component register access functions

  Copyright (C) ARM Limited, 2013. All rights reserved.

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
#include "cs_reg_access.h"


int cs_device_diag_quiet(cs_device_t dev, int quiet)
{
    struct cs_device *d = (struct cs_device *)dev;
    int previous;
    if (d == NULL) {
        return cs_report_error("invalid device descriptor");
    }
    previous = d->diag_quiet;
    d->diag_quiet = quiet != 0;
    return previous;
}

unsigned int cs_device_error_mask(cs_device_t dev)
{
    if (dev == CS_ERRDESC) {
        cs_report_error("invalid device descriptor");
        return CS_DEVICE_ERROR_API;
    }
    return DEV(dev)->sticky_errors;
}

int cs_device_clear_errors(cs_device_t dev, unsigned int mask)
{
    if (dev == CS_ERRDESC) {
        return cs_report_error("invalid device descriptor");
    }
    DEV(dev)->sticky_errors &= ~mask;
    return 0;
}

int cs_device_read32_ex(cs_device_t dev, unsigned int off, uint32_t *value,
                        unsigned int flags)
{
    return _cs_read32_ex((struct cs_device *)dev, off, value, flags);
}

int cs_device_write32_ex(cs_device_t dev, unsigned int off, uint32_t value,
                         unsigned int flags)
{
    struct cs_device *d = (struct cs_device *)dev;
    if (cs_check_register_quiet(d, off, 4, flags & CS_ACCESS_QUIET) < 0) {
        return -1;
    }
    if (_cs_unlock_ex(d, flags) < 0) {
        return -1;
    }
    return _cs_write32_ex(d, off, value, flags);
}

int cs_device_read64_ex(cs_device_t dev, unsigned int off, uint64_t *value,
                        unsigned int flags)
{
    return _cs_read64_ex((struct cs_device *)dev, off, value, flags);
}

int cs_device_write64_ex(cs_device_t dev, unsigned int off, uint64_t value,
                         unsigned int flags)
{
    struct cs_device *d = (struct cs_device *)dev;
    if (cs_check_register_quiet(d, off, 8, flags & CS_ACCESS_QUIET) < 0) {
        return -1;
    }
    if (_cs_unlock_ex(d, flags) < 0) {
        return -1;
    }
    return _cs_write64_ex(d, off, value, flags);
}

uint32_t cs_device_read32(cs_device_t dev, unsigned int off)
{
    uint32_t value;
    cs_device_read32_ex(dev, off, &value, CS_ACCESS_DEFAULT);
    return value;
}

#if CSAL_LEGACY32
uint32_t cs_device_read(cs_device_t dev, unsigned int off)
{
    return cs_device_read32(dev, off);
}
#endif

int cs_device_read32x2_ex(cs_device_t dev, unsigned int hioff,
                          unsigned int looff, uint64_t *value,
                          unsigned int flags)
{
    struct cs_device *d = (struct cs_device *)dev;
    uint32_t hi, lo;
    *value = 0;
    if (cs_check_register_quiet(d, hioff, 4, flags & CS_ACCESS_QUIET) < 0 ||
        cs_check_register_quiet(d, looff, 4, flags & CS_ACCESS_QUIET) < 0) {
        return -1;
    }
    if (_cs_read32_ex(d, hioff, &hi, flags) < 0 ||
        _cs_read32_ex(d, looff, &lo, flags) < 0) {
        return -1;
    }
    *value = ((uint64_t)hi << 32) | lo;
    return 0;
}

uint64_t cs_device_read32x2(cs_device_t dev, unsigned int hioff, unsigned int looff)
{
    uint64_t value;
    cs_device_read32x2_ex(dev, hioff, looff, &value, CS_ACCESS_DEFAULT);
    return value;
}

uint64_t cs_device_read64(cs_device_t dev, unsigned int off)
{
    uint64_t value;
    cs_device_read64_ex(dev, off, &value, CS_ACCESS_DEFAULT);
    return value;
}

int cs_device_write32(cs_device_t dev, unsigned int off, uint32_t data)
{
    return cs_device_write32_ex(dev, off, data, CS_ACCESS_DEFAULT);
}

#if CSAL_LEGACY32
int cs_device_write(cs_device_t dev, unsigned int off, uint32_t data)
{
    return cs_device_write32(dev, off, data);
}
#endif

int cs_device_write64(cs_device_t dev, unsigned int off, uint64_t data)
{
    return cs_device_write64_ex(dev, off, data, CS_ACCESS_DEFAULT);
}

int cs_device_write32_only(cs_device_t dev, unsigned int off, uint32_t data)
{
    return cs_device_write32_ex(dev, off, data, CS_ACCESS_WO);
}

#if CSAL_LEGACY32
int cs_device_write_only(cs_device_t dev, unsigned int off, uint32_t data)
{
    return cs_device_write32_only(dev, off, data);
}
#endif

int cs_device_write32_masked(cs_device_t dev, unsigned int offset,
                             uint32_t data, uint32_t bitmask)
{
    if (cs_check_register((struct cs_device *)dev, offset, 4) < 0) {
        return -1;
    }
    /* Unlock the device if it is locked */
    _cs_unlock(DEV(dev));
    return _cs_write32_mask(DEV(dev), offset, bitmask, data);
}

#if CSAL_LEGACY32
int cs_device_write_masked(cs_device_t dev, unsigned int offset,
                           uint32_t data, uint32_t bitmask)
{
    return cs_device_write32_masked(dev, offset, data, bitmask);
}
#endif


int cs_device_set32(cs_device_t dev, unsigned int off, uint32_t bits)
{
    if (cs_check_register((struct cs_device *)dev, off, 4) < 0) {
        return -1;
    }
    _cs_unlock(DEV(dev));
    return _cs_set32(DEV(dev), off, bits);
}

#if CSAL_LEGACY32
int cs_device_set(cs_device_t dev, unsigned int off, uint32_t bits)
{
    return cs_device_set32(dev, off, bits);
}
#endif

int cs_device_clear32(cs_device_t dev, unsigned int off, uint32_t bits)
{
    if (cs_check_register((struct cs_device *)dev, off, 4) < 0) {
        return -1;
    }
    _cs_unlock(DEV(dev));
    return _cs_clear32(DEV(dev), off, bits);
}

#if CSAL_LEGACY32
int cs_device_clear(cs_device_t dev, unsigned int off, uint32_t bits)
{
    return cs_device_clear32(dev, off, bits);
}
#endif

int cs_device_wait32(cs_device_t dev, unsigned int offset,
                     uint32_t bit_mask, cs_reg_waitbits_op_t operation,
                     uint32_t pattern, uint32_t *p_last_val)
{
    if (cs_check_register((struct cs_device *)dev, offset, 4) < 0) {
        return -1;
    }
    if (operation < CS_REG_WAITBITS_ALL_1 || operation >= CS_REG_WAITBITS_END) {
        DEV(dev)->sticky_errors |= CS_DEVICE_ERROR_ARGUMENT;
        return cs_report_device_error(DEV(dev), "invalid wait operation");
    }
    _cs_unlock(DEV(dev));

    return _cs_waitbits32(DEV(dev), offset, bit_mask, operation, pattern,
                          p_last_val);
}

#if CSAL_LEGACY32
int cs_device_wait(cs_device_t dev, unsigned int offset,
                   uint32_t bit_mask, cs_reg_waitbits_op_t operation,
                   uint32_t pattern, uint32_t *p_last_val)
{
    return cs_device_wait32(dev, offset, bit_mask, operation, pattern,
                            p_last_val);
}
#endif

int cs_device_set_wait_repeats(int n_wait_repeat_count)
{
    if (n_wait_repeat_count < 1) {
        return cs_report_error("invalid wait repeat count");
    }
    _cs_set_wait_iterations(n_wait_repeat_count);
    return 0;
}

cs_physaddr_t cs_device_address(cs_device_t dev)
{
    struct cs_device *d = DEV(dev);
    return d->phys_addr;
}

unsigned short cs_device_part_number(cs_device_t dev)
{
    struct cs_device *d = DEV(dev);
    return d->part_number;
}


int cs_device_unlock(cs_device_t dev)
{
    return _cs_unlock(DEV(dev));
}


int cs_device_lock(cs_device_t dev)
{
    return _cs_lock(DEV(dev));
}


int cs_device_claim(cs_device_t dev)
{
    return _cs_claim(DEV(dev));
}


int cs_device_unclaim(cs_device_t dev)
{
    return _cs_unclaim(DEV(dev));
}


int cs_device_diag_set(cs_device_t dev, int tracing)
{
#if DIAG
    DEV(dev)->diag_tracing = tracing;
    return 0;
#else
    return -1;
#endif
}

/*
 * Barriers.
 *
 * These ensure completion of a write to a device, and they take a device parameter
 * because there might in principle be different ways of accessing devices.
 * E.g. if a device was accessed through an AXI-AP we might need to push a
 * barrier through the AP.
 *
 * As it is, we assume any MEM-AP is an APB-AP so doesn't need additional
 * action other than the barrier on the write to the MEM-AP itself.
 */

void cs_device_data_barrier(cs_device_t dev)
{
    (void)dev; /* Currently none of the barrier methods are device-specific */
#ifndef USE_DEVMEMD
#if __ARM_ARCH >= 7
    __asm__ __volatile__("dmb sy");
#endif
#else
    /* devmemd can be assumed to have executed sufficient barriers */
#endif
}

void cs_device_instruction_barrier(cs_device_t dev)
{
    (void)dev; /* Currently none of the barrier methods are device-specific */
#ifndef USE_DEVMEMD
#if __ARM_ARCH >= 7
    __asm__ __volatile__("dsb sy");
#endif
#else
    /* devmemd can be assumed to have executed sufficient barriers */
#endif
}

/* end of cs_reg_access.c */
