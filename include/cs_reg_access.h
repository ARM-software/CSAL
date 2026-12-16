/*!
 * \file       cs_reg_access.h
 * \brief      CS Access API - Generic CoreSight register access.
 *
 * \copyright  Copyright (C) ARM Limited, 2014. All rights reserved.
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

#ifdef __cplusplus
extern "C" {
#endif
#ifndef _included_cs_reg_access_h
#define _included_cs_reg_access_h

/** \defgroup registerlevel Register-level device programming API
 *
 *  Set of API calls to operate on individual device registers.
 *  Registers can be access as complete reads and writes, or individual
 *  bits can be accessed, while leaving other bits unchanged.
 * @{
 */

/** Register access flags. Combine flags with bitwise OR.
 * Unrecognized bits are passed through to the access helpers.
 */
#define CS_ACCESS_DEFAULT 0x00u /**< Inherit device/global diagnostic policy. */
#define CS_ACCESS_QUIET   0x01u /**< Suppress output, including during unlock. */
#define CS_ACCESS_WO      0x02u /**< Never read back the written register. */
#define CS_ACCESS_CHECKED 0x04u /**< Request readback; WO takes precedence. */

/** Read a 32-bit register with explicit access flags.
 * The device must be valid and value must point to writable storage.
 * No unlock is performed. Detected failures return zero through value and
 * latch an error. QUIET also suppresses diagnostics from indirect MEM-AP
 * accesses without changing the MEM-AP's device policy. Remote devmemd access
 * still uses system calls; MMIO processor faults are not caught.
 *
 * \param dev device descriptor
 * \param off register offset in bytes, aligned to 4 bytes
 * \param value valid address receiving register data
 * \param flags access flags, passed through to the internal helpers
 * \return 0 on success, -1 on failure.
 */
int cs_device_read32_ex(cs_device_t dev, unsigned int off, uint32_t *value,
                        unsigned int flags);

/** Read a 64-bit register with explicit access flags.
 * The requirements and behavior of cs_device_read32_ex() apply.
 *
 * \param dev device descriptor
 * \param off register offset in bytes, aligned to 8 bytes
 * \param value valid address receiving register data
 * \param flags access flags, passed through to the internal helpers
 * \return 0 on success, -1 on failure.
 */
int cs_device_read64_ex(cs_device_t dev, unsigned int off, uint64_t *value,
                        unsigned int flags);

/** Write a 32-bit register with explicit access flags.
 * Unlocks the device if needed, then writes the register. Flags apply to the
 * entire operation, including unlock and indirect MEM-AP accesses. CHECKED
 * requests readback even if diagnostic checking is disabled; WO overrides
 * CHECKED and inherited checking for the written register. QUIET suppresses
 * output while preserving checks, return values, counters and sticky bits.
 * Readback mismatches return -1 and latch CS_DEVICE_ERROR_READBACK without
 * incrementing API error counters. A mismatch alone need not imply failure
 * of the hardware operation. The device must be valid.
 *
 * \param dev device descriptor
 * \param off register offset in bytes, aligned to 4 bytes
 * \param value value to write
 * \param flags access flags, passed through to the internal helpers
 * \return 0 on success, -1 on validation, unlock, access or readback failure.
 */
int cs_device_write32_ex(cs_device_t dev, unsigned int off, uint32_t value,
                         unsigned int flags);

/** Write a 64-bit register with explicit access flags.
 * The requirements and behavior of cs_device_write32_ex() apply.
 *
 * \param dev device descriptor
 * \param off register offset in bytes, aligned to 8 bytes
 * \param value value to write
 * \param flags access flags, passed through to the internal helpers
 * \return 0 on success, -1 on validation, unlock, access or readback failure.
 */
int cs_device_write64_ex(cs_device_t dev, unsigned int off, uint64_t value,
                         unsigned int flags);

/** Sticky device error categories. Successful operations do not clear errors. */
#define CS_DEVICE_ERROR_API       0x01u
#define CS_DEVICE_ERROR_ARGUMENT  0x02u
#define CS_DEVICE_ERROR_MAPPING   0x04u
#define CS_DEVICE_ERROR_TIMEOUT   0x08u
/** Diagnostic readback mismatch; does not increment API error counters.
 * Hardware register semantics or an unimplemented function can legitimately
 * cause a mismatch; this bit alone does not imply an operational failure.
 */
#define CS_DEVICE_ERROR_READBACK  0x10u
/** Lock status indicates failure to lock or unlock the device. */
#define CS_DEVICE_ERROR_LOCK      0x20u
/** Select all sticky errors, including any categories added in the future. */
#define CS_DEVICE_ERROR_ALL       (~0u)

/** Exchange the per-device diagnostic suppression override.
 * Nonzero quiet suppresses diagnostics during generic register accesses,
 * including error messages,
 * regardless of global tracing settings. Validation, checking, counters and
 * sticky indications remain active. Save the returned value and pass it back
 * to restore the previous override after a sequence of accesses.
 *
 * Internal MEM-AP accesses inherit suppression for this operation only;
 * the MEM-AP device's override and explicit user accesses are unaffected.
 * Callers must serialize changes and accesses to the target device.
 * For valid descriptors and established local MMIO mappings, these accesses
 * do not invoke diagnostic output or assertions. This provides no system-call
 * guarantee for remote devmemd accesses.
 * The device must be a valid, previously initialized descriptor.
 *
 * \param dev device descriptor
 * \param quiet nonzero to suppress output, zero to restore normal diagnostics
 * \return previous override (0 or 1), or -1 for a null descriptor.
 */
int cs_device_diag_quiet(cs_device_t dev, int quiet);

/** Return latched errors. Invalid descriptors report a global API error.
 * Errors are observational: they do not disable subsequent operations.
 * As with device accesses, callers must serialize access to this state.
 */
unsigned int cs_device_error_mask(cs_device_t dev);

/** Clear the sticky error bits selected by mask (bits set to 1).
 * Bits not selected by mask remain unchanged; a zero mask does nothing.
 * Pass CS_DEVICE_ERROR_ALL to clear all sticky errors, for example:
 * cs_device_clear_errors(dev, CS_DEVICE_ERROR_ALL).
 * This does not reset diagnostic error counters.
 * \param dev device descriptor
 * \param mask sticky bits to clear; CS_DEVICE_ERROR_ALL selects all bits.
 *
 * \return 0 on success, -1 on failure.
 */
int cs_device_clear_errors(cs_device_t dev, unsigned int mask);

/** Physical address for device.  
 *  This will be zero for a non-mapped replicator.
 *
 *  For a device accessed via a MEM-AP, it will be the address behind the MEM-AP.
 *
 *   \param dev     device descriptor
 *   \return Physical address for the device.
 *   
 */
cs_physaddr_t cs_device_address(cs_device_t dev);

/** Return the 3-hex-digit CoreSight part number for a device,
 *  e.g. 0x95F for a Cortex-A15 PTM.
 *  It should not normally be necessary to test this part number.
 *   \param dev     device descriptor
 *   \return Value of the CoreSight part number
 */
unsigned short cs_device_part_number(cs_device_t dev);

/** Read a 32-bit value from a device register
  * Detected failures return zero and latch an error. This does not catch
  * processor faults during MMIO. Inspect the error mask after a logical
  * operation; zero is also valid register data.
  *   \param dev     device descriptor
  *   \param offset  register address offset, in bytes
  *   \return        Value in the register.
*/
uint32_t cs_device_read32(cs_device_t dev, unsigned int offset);

#if CSAL_LEGACY32
/** Legacy alias for cs_device_read32(). */
CSAL_DEPRECATED("use cs_device_read32() instead")
uint32_t cs_device_read(cs_device_t dev, unsigned int offset);
#endif

/** Read a register pair with explicit status and access flags.
 * Validates both offsets before accessing hardware, then reads high followed
 * by low. Stops on failure and returns zero through value, never partial data.
 * No unlock is performed. The caller must supply a valid writable address.
 *
 * \param dev device descriptor
 * \param hioff high-word register offset, aligned to 4 bytes
 * \param looff low-word register offset, aligned to 4 bytes
 * \param value valid address receiving the combined value
 * \param flags CS_ACCESS_* flags, passed through to both reads
 * \return 0 on success, -1 on failure.
 */
int cs_device_read32x2_ex(cs_device_t dev, unsigned int hioff,
                          unsigned int looff, uint64_t *value,
                          unsigned int flags);

/** Read a 64-bit value from a pair of device registers
  *   \param dev     device descriptor
  *   \param hioff   register offset for high word
  *   \param looff   register offset for low word
  *   \return        value in the register pair
*/
uint64_t cs_device_read32x2(cs_device_t dev, unsigned int hioff, unsigned int looff);

/** Read a 64-bit value from a 64-bit device register
  *   \param dev     device descriptor
  *   \param offset  offset for the 64-bit register
  *   \return        value in the 64-bit register
*/
uint64_t cs_device_read64(cs_device_t dev, unsigned int off);

/** Write a 32-bit value to a device register.
  *
  * This should be used for normal configuration registers that are expected to
  * read back the value written.
  *
  *   \param dev     device descriptor
  *   \param offset  register address offset, in bytes
  *   \param data    value to write to the register.
  */
int cs_device_write32(cs_device_t dev, unsigned int offset, uint32_t data);

#if CSAL_LEGACY32
/** Legacy alias for cs_device_write32(). */
CSAL_DEPRECATED("use cs_device_write32() instead")
int cs_device_write(cs_device_t dev, unsigned int offset, uint32_t data);
#endif

/** Write a value to a 64-bit device register.
  *
  *   \param dev     device descriptor
  *   \param offset  register offset, in bytes
  *   \param data    64-bit value to write to the register
  */
int cs_device_write64(cs_device_t dev, unsigned int offset, uint64_t data);

/** Write a 32-bit value to a device register.
  *
  * This should be used for write-only registers that do not read back the value written.
  *
  *   \param dev     device descriptor
  *   \param offset  register address offset, in bytes
  *   \param data    value to write to the register.
  */
int cs_device_write32_only(cs_device_t dev, unsigned int offset,
                           uint32_t data);

#if CSAL_LEGACY32
/** Legacy alias for cs_device_write32_only(). */
CSAL_DEPRECATED("use cs_device_write32_only() instead")
int cs_device_write_only(cs_device_t dev, unsigned int offset, uint32_t data);
#endif

/** Write a 32-bit value to a device register using a bitmask.
  *
  * Uses a read-modify-write operation. The value written is masked 
  * with the bitmask - only the bits set in the mask are changed in the written
  * value.
  *
  *   \param dev     device descriptor
  *   \param offset  register address offset, in bytes
  *   \param data    value to write to the register.
  *   \param bitmask bits to write - a '1' bit in the mask will write the bit from the data value.
  */
int cs_device_write32_masked(cs_device_t dev, unsigned int offset,
                             uint32_t data, uint32_t bitmask);

#if CSAL_LEGACY32
/** Legacy alias for cs_device_write32_masked(). */
CSAL_DEPRECATED("use cs_device_write32_masked() instead")
int cs_device_write_masked(cs_device_t dev, unsigned int offset,
                           uint32_t data, uint32_t bitmask);
#endif

/**
 *   Set bit(s) in a 32-bit device register, using a read-modify-write operation.
 *
 *   \param dev     device descriptor
 *   \param offset  register offset, in bytes
 *   \param bits    bits to set - a '1' bit in the mask will set the bit.
 */
int cs_device_set32(cs_device_t dev, unsigned int offset, uint32_t bits);

#if CSAL_LEGACY32
/** Legacy alias for cs_device_set32(). */
CSAL_DEPRECATED("use cs_device_set32() instead")
int cs_device_set(cs_device_t dev, unsigned int offset, uint32_t bits);
#endif

/**
 *   Clear bit(s) in a 32-bit device register, using a read-modify-write operation.
 *
 *   \param dev     device descriptor
 *   \param offset  register offset, in bytes
 *   \param bits    bits to clear - a '1' bit in the mask will clear the bit.
 */
int cs_device_clear32(cs_device_t dev, unsigned int offset, uint32_t bits);

#if CSAL_LEGACY32
/** Legacy alias for cs_device_clear32(). */
CSAL_DEPRECATED("use cs_device_clear32() instead")
int cs_device_clear(cs_device_t dev, unsigned int offset, uint32_t bits);
#endif

/**
 *   Wait for bit(s) in a 32-bit device register, to achieve a given state.
 *   Wait function defined by the enum values in #cs_reg_waitbits_op_t.
 *   Value of register on match (or last failed match value) can be returned if 
 *   <tt> \b p_last_val </tt> pointer is set to a valid location to store the value.
 *
 *   \param dev     device descriptor
 *   \param offset  register address offset within the device, in bytes.
 *   \param bit_mask bit(s) to wait on - bits set to 1 in the mask will be used.
 *   \param operation test operations to use. See the CS_REG_WAITBITS_* enum values.
 *   \param pattern bit pattern to wait for in masked bits. Only used if CS_REGWAIT_BITS_PTTRN used as operation.
 *   \param p_last_val pointer to storage for the last read value of the register.
 * 
 */
int cs_device_wait32(cs_device_t dev, unsigned int offset,
                     uint32_t bit_mask, cs_reg_waitbits_op_t operation,
                     uint32_t pattern, uint32_t *p_last_val);

#if CSAL_LEGACY32
/** Legacy alias for cs_device_wait32(). */
CSAL_DEPRECATED("use cs_device_wait32() instead")
int cs_device_wait(cs_device_t dev, unsigned int offset,
                   uint32_t bit_mask, cs_reg_waitbits_op_t operation,
                   uint32_t pattern, uint32_t *p_last_val);
#endif


/**
 *   Device data barrier.
 *
 *   This is needed when a device register write must complete
 *   (i.e. be observed by the device) before an access to normal memory.
 */
void cs_device_data_barrier(cs_device_t dev);

/**
 *   Device instruction barrier.
 *
 *   This is needed when a device register write must complete before
 *   any further local code execution. A situation where this might be needed
 *   is when programming the current core's ETM prior to executing code that
 *   must be traced. It should not normally be necessary.
 */
void cs_device_instruction_barrier(cs_device_t dev);


/**
 *   Number of repeat register checks the library will do when waiting on bits to
 *   change in a register. 
 * 
 *   This applies to both explicit cs_device_wait32() calls and implicit library
 *   functionality such as ETM programming that requires waiting on bits.
 *
 *   Library default is 32.
 *
 *   \param n_wait_repeat_count  number of times a register will be checked for bit value (at least 1)
 *   \return 0 on success, -1 for an invalid count; the previous count is retained.
 */
int cs_device_set_wait_repeats(int n_wait_repeat_count);


/**
 *   Set a flag in our device object to print all register accesses.
 *   Return -1 if the library was not built with this feature enabled.
 *   Default device tracing state is as set by cs_diag_set(), or disabled.
 *   Note that ths is an internal library feature and unrelated to hardware tracing.
 *
 *   \param dev        device descriptor
 *   \param tracing    set to 1 to trace register writes
 */
int cs_device_diag_set(cs_device_t dev, int tracing);


/**
 *   Print out a summary of the device.
 */
void cs_device_diag_summary(cs_device_t dev);


/**
 *   Unlock a device. Not normally necessary - library does it automatically.
 *   May be necessary if another agent has locked the device.
 *
 *   \param dev     device descriptor
 */
int cs_device_unlock(cs_device_t dev);


/**
 *   Lock a device. May be done as a precaution after programming.
 *
 *   \param dev     device descriptor
 */
int cs_device_lock(cs_device_t dev);


/**
 *   Claim a device using the claim tag.
 *   Whether internal or external claim tag is used is controlled by a
 *   global flag (claim_external).
 *   Also registers the device for automatic unclaim on shutdown.
 *
 *   \param dev     device desriptor
 */
int cs_device_claim(cs_device_t dev);


/*
 *   Unclaim a device.
 *
 *   \param dev     device descriptor
 */
int cs_device_unclaim(cs_device_t dev);


/**
 *   Check if a device is powered, if possible.
 *   \return CS_POWER_ON, CS_POWER_OFF, CS_POWER_UNKNOWN if unsupported,
 *           or CS_POWER_ERROR on access failure.
 *
 *   \param dev     device descriptor
 */
int cs_device_is_powered(cs_device_t dev);
#define CS_POWER_ERROR -2
#define CS_POWER_UNKNOWN -1
#define CS_POWER_OFF 0
#define CS_POWER_ON 1


/** @} */

#endif /* _included_cs_reg_access_h */

#ifdef __cplusplus
}
#endif
/* end of  cs_reg_access.h */
