/*
  CoreSight access library demonstrator

  ST-Ericsson Snowball and ARM Versatile Express TC2 boards are currently supported out-of-the-box.

  Copyright (C) ARM Limited, 2013-2016. All rights reserved.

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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "cs_demo_affinity.h"

#include <sched.h>
#include <stdio.h>

/** Show process current affinity */
int show_affinity(void)
{
    int rc, n;
    unsigned int i;
    cpu_set_t cpus;
    rc = sched_getaffinity(/*calling process */ 0, sizeof cpus, &cpus);
    if (rc < 0) {
        perror("sched_getaffinity");
        return rc;
    }
    printf("** Currently affine CPUs:");
    /* On older kernels, CPU_COUNT is not available */
#ifdef CPU_COUNT
    n = CPU_COUNT(&cpus);
#else
    n = CPU_SETSIZE;
#endif
    for (i = 0; i < CPU_SETSIZE && n > 0; ++i) {
        if (CPU_ISSET(i, &cpus)) {
            printf(" #%u", i);
            --n;
        }
    }
    printf("\n");
    return rc;
}

