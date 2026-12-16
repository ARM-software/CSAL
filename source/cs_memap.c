/*!
 * \file       cs_memap.c
 * \brief      CS Access API - access MEM-AP devices
 *
 * Only basic features of MEM-AP are provided, primarily aimed at when
 * we need to access other CoreSight devices via a MEM-AP.
 *
 * \copyright  Copyright (C) ARM Limited, 2021. All rights reserved.
 * 
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *     http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "cs_access_cmnfns.h"
#include "cs_memap.h"

static int cs_memap_set_access_size_bytes(struct cs_device *d, unsigned int size, unsigned int flags)
{
    uint32_t csw, ncsw, csw_size;

    if (size != 4 && size != 8) {
        return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET, "invalid MEM-AP transfer size");
    }
    if (size == 8 && !d->v.memap.data_64bit) {
        return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET, "MEM-AP does not support 64-bit transfers");
    }
    if (d->v.memap.access_size_valid && d->v.memap.current_access_size == size) {
        return 0;
    }

    csw_size = size == 8 ? CS_MEMAP_CSW_SIZE_64 : CS_MEMAP_CSW_SIZE_32;
    if (_cs_read32_ex(d, CS_MEMAP_CSW, &csw, flags) < 0) {
        return -1;
    }
    ncsw = (csw & ~CS_MEMAP_CSW_SIZE_MASK) | csw_size;
    if (ncsw != csw) {
        int rc = _cs_write32_ex(d, CS_MEMAP_CSW, ncsw, flags & ~CS_ACCESS_WO);
        if (rc) {
            d->v.memap.access_size_valid = 0;
            return rc;
        }
    }

    d->v.memap.current_access_size = size;
    d->v.memap.access_size_valid = 1;
    return 0;
}

static uint32_t cs_memap_security_mask(const struct cs_device *d)
{
    if (d->v.memap.n_security_bits == 0) {
        return 0;
    }
    if (d->v.memap.n_security_bits == 1) {
        return CS_MEMAP_CSW_PROT_NS;
    }
    return CS_MEMAP_CSW_SECURITY_MASK;
}

static int cs_memap_set_security_state_raw(struct cs_device *d, cs_security_t state)
{
    uint32_t csw, ncsw;
    uint32_t mask;

    if (state > 3) {
        return cs_report_device_error(d, "invalid MEM-AP security state %u", state);
    }
    if ((unsigned int)state >= (1U << d->v.memap.n_security_bits)) {
        return cs_report_device_error(d, "MEM-AP does not support security state %u", state);
    }
    if (d->v.memap.security_state_valid && d->v.memap.security_state == state) {
        return 0;
    }

    mask = cs_memap_security_mask(d);
    if (mask == 0) {
        d->v.memap.security_state = state;
        d->v.memap.security_state_valid = 1;
        return 0;
    }

    csw = _cs_read32(d, CS_MEMAP_CSW);
    ncsw = csw & ~mask;
    if (state & 1) {
        ncsw |= CS_MEMAP_CSW_PROT_NS;
    }
    if (state & 2) {
        ncsw |= CS_MEMAP_CSW_NSE;
    }
    if (ncsw != csw) {
        int rc = _cs_write32(d, CS_MEMAP_CSW, ncsw);
        if (rc) {
            d->v.memap.security_state_valid = 0;
            return rc;
        }
    }

    d->v.memap.security_state = state;
    d->v.memap.security_state_valid = 1;
    return 0;
}

/*
 * Prepare to read from or write to an address in the MEM-AP's address space,
 * and return a suitable register offset.
 *
 * Note: this deals with 32-bit and 64-bit aligned accesses only.
 */
static int cs_memap_write_TAR_access(struct cs_device *d, cs_physaddr_t addr, unsigned int flags);

static int cs_memap_prepare(struct cs_device *d, cs_physaddr_t addr,
                             unsigned int access_size, unsigned int *p_reg, unsigned int flags)
{
    cs_physaddr_t base;
    unsigned int reg;
    int rc;

    if ((addr & (access_size - 1)) != 0) {
        return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET,
                                      "unaligned MEM-AP %u-bit access at %" CS_PHYSFMT,
                                      access_size * 8, addr);
    }
    rc = cs_memap_set_access_size_bytes(d, access_size, flags);
    if (rc) {
        return rc;
    }
    if (d->v.memap.DAR_present) {
        /* Use one of the 256 Direct Access Registers */
        base = addr & ~0x3ff;
        reg = CS_MEMAP_DAR0 + (addr - base);
    } else {
        /* Use one of the four banked data registers */
        base = addr & ~0xf;
        reg = CS_MEMAP_BD0 + (addr - base);
    }
    if (!d->v.memap.TAR_valid || d->v.memap.cached_TAR != base) {
        rc = cs_memap_write_TAR_access(d, base, flags);
        if (rc) {
            return rc;
        }
    }
    *p_reg = reg;
    return 0;
}


int cs_memap_set_security_state(cs_device_t dev, cs_security_t state)
{
    struct cs_device *d = DEV(dev);
    assert(d->devclass & CS_DEVCLASS_MEMAP);
    return cs_memap_set_security_state_raw(d, state);
}


int cs_memap_invalidate_TAR(cs_device_t dev)
{
    struct cs_device *d = (struct cs_device *)dev;
    if (d == NULL) {
        return cs_report_error("invalid MEM-AP descriptor");
    }
    if (!(d->devclass & CS_DEVCLASS_MEMAP)) {
        d->sticky_errors |= CS_DEVICE_ERROR_ARGUMENT;
        return cs_report_device_error(d, "device is not a MEM-AP");
    }
    d->v.memap.TAR_valid = 0;
    return 0;
}


/*
 * Read from a memory location, via a MEM-AP.
 */
int _cs_memap_read32(struct cs_device *d, cs_physaddr_t addr, uint32_t *value,
               unsigned int flags)
{
    unsigned int reg;
    *value = 0;
    if (cs_memap_prepare(d, addr, 4, &reg, flags) < 0) {
        return -1;
    }
    return _cs_read32_ex(d, reg, value, flags);
}

int cs_memap_read32_ex(cs_device_t dev, cs_physaddr_t addr, uint32_t *value,
                        unsigned int flags)
{
    return _cs_memap_read32(DEV(dev), addr, value, flags);
}

uint32_t cs_memap_read32(cs_device_t dev, cs_physaddr_t addr)
{
    uint32_t value;
    cs_memap_read32_ex(dev, addr, &value, CS_ACCESS_DEFAULT);
    return value;
}

int _cs_memap_write32(struct cs_device *d, cs_physaddr_t addr, uint32_t data,
               unsigned int flags)
{
    unsigned int reg;
    if (cs_memap_prepare(d, addr, 4, &reg, flags) < 0) {
        return -1;
    }
    return _cs_write32_ex(d, reg, data, flags);
}

int cs_memap_write32(cs_device_t dev, cs_physaddr_t addr, uint32_t data)
{
    return _cs_memap_write32(DEV(dev), addr, data, CS_ACCESS_DEFAULT);
}

int _cs_memap_read64(struct cs_device *d, cs_physaddr_t addr, uint64_t *value,
               unsigned int flags)
{
    unsigned int reg;
    *value = 0;
    if ((addr & 7) != 0) {
        return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET, "unaligned MEM-AP 64-bit access");
    }
    if (!d->v.memap.data_64bit) {
        uint32_t lo, hi;
        if (_cs_memap_read32(d, addr, &lo, flags) < 0 ||
            _cs_memap_read32(d, addr + 4, &hi, flags) < 0) {
            return -1;
        }
        *value = ((uint64_t)hi << 32) | lo;
        return 0;
    }
    if (cs_memap_prepare(d, addr, 8, &reg, flags) < 0) {
        return -1;
    }
    return _cs_read64_ex(d, reg, value, flags);
}

int cs_memap_read64_ex(cs_device_t dev, cs_physaddr_t addr, uint64_t *value,
                        unsigned int flags)
{
    return _cs_memap_read64(DEV(dev), addr, value, flags);
}

uint64_t cs_memap_read64(cs_device_t dev, cs_physaddr_t addr)
{
    uint64_t value;
    cs_memap_read64_ex(dev, addr, &value, CS_ACCESS_DEFAULT);
    return value;
}

int _cs_memap_write64(struct cs_device *d, cs_physaddr_t addr, uint64_t data,
               unsigned int flags)
{
    unsigned int reg;
    if ((addr & 7) != 0) {
        return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET, "unaligned MEM-AP 64-bit access");
    }
    if (!d->v.memap.data_64bit) {
        if (_cs_memap_write32(d, addr, (uint32_t)data, flags) < 0) {
            return -1;
        }
        return _cs_memap_write32(d, addr + 4, (uint32_t)(data >> 32), flags);
    }
    if (cs_memap_prepare(d, addr, 8, &reg, flags) < 0) {
        return -1;
    }
    return _cs_write64_ex(d, reg, data, flags);
}

int cs_memap_write64(cs_device_t dev, cs_physaddr_t addr, uint64_t data)
{
    return _cs_memap_write64(DEV(dev), addr, data, CS_ACCESS_DEFAULT);
}

/*
 * Get the current value of the TAR
 */
int cs_memap_read_TAR_ex(cs_device_t dev, cs_physaddr_t *value,
                        unsigned int flags)
{
    struct cs_device *d = DEV(dev);
    uint32_t lo;
    cs_physaddr_t tar;
    *value = 0;
    if (_cs_read32_ex(d, CS_MEMAP_TAR, &lo, flags) < 0) {
        return -1;
    }
    tar = lo;
#ifdef LPAE
    if (d->v.memap.memap_LPAE) {
        uint32_t hi;
        if (_cs_read32_ex(d, CS_MEMAP_TARHI, &hi, flags) < 0) {
            return -1;
        }
        tar |= (cs_physaddr_t)hi << 32;
    }
#endif
    *value = tar;
    return 0;
}

cs_physaddr_t cs_memap_read_TAR(cs_device_t dev)
{
    cs_physaddr_t value;
    cs_memap_read_TAR_ex(dev, &value, CS_ACCESS_DEFAULT);
    return value;
}


/*
 * Set the current value of the TAR
 */
static int cs_memap_write_TAR_access(struct cs_device *d, cs_physaddr_t addr, unsigned int flags)
{
    int rc;
#ifdef LPAE
    if (!d->v.memap.memap_LPAE && (addr >> 32) != 0) {
        return cs_report_device_error_quiet(d, flags & CS_ACCESS_QUIET,
                                      "MEM-AP does not support address %" CS_PHYSFMT,
                                      addr);
    }
#endif
    rc = _cs_write32_ex(d, CS_MEMAP_TAR, addr, flags & ~CS_ACCESS_WO);
    if (rc) {
        return rc;
    }
#ifdef LPAE
    if (d->v.memap.memap_LPAE) {
        rc = _cs_write32_ex(d, CS_MEMAP_TARHI, (addr >> 32), flags & ~CS_ACCESS_WO);
        if (rc) {
            d->v.memap.TAR_valid = 0;
            return rc;
        }
    }
#endif
    d->v.memap.cached_TAR = addr;
    d->v.memap.TAR_valid = 1;
    return 0;
}


int cs_memap_write_TAR(cs_device_t dev, cs_physaddr_t addr)
{
    return cs_memap_write_TAR_access(DEV(dev), addr, CS_ACCESS_DEFAULT);
}


/*
 * Check for, and optionally reset, a transfer error
 */
int cs_memap_check_error(cs_device_t dev, int reset)
{
    struct cs_device *d = DEV(dev);
    uint32_t trr;
    if (_cs_read32_ex(d, CS_MEMAP_TRR, &trr, CS_ACCESS_DEFAULT) < 0) {
        return -1;
    }
    if (reset && (trr & CS_MEMAP_TRR_ERR)) {
        if (_cs_write32_wo(d, CS_MEMAP_TRR, CS_MEMAP_TRR_ERR) < 0) {
            return -1;
        }
    }
    return (trr & CS_MEMAP_TRR_ERR) != 0;
}

/* end of cs_memap.c */
