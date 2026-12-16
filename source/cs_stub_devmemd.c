/*!
 * \file       cs_stub_devmemd.c
 * \brief      Stub API for remote access via devmemd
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

#ifdef USE_DEVMEMD

#include "cs_stub_devmemd.h"

#include "../devmemd/devmemd.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <errno.h>

#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int devmemd_fd = -1;

static int devmemd_req(devmemd_request_t *req, devmemd_response_t *rsp)
{
    static unsigned int seq;
    devmemd_response_t lrsp;
    size_t done = 0;
    ssize_t n;
    if (devmemd_fd < 0) {
        return -1;
    }
    if (rsp == NULL) {
        rsp = &lrsp;
    }
    memset(rsp, 0, sizeof *rsp);
    req->seq = ++seq;
    req->pkt_len = sizeof *req;
    while (done < sizeof *req) {
        n = send(devmemd_fd, (char *)req + done, sizeof *req - done, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            goto failed;
        }
        done += n;
    }
    done = 0;
    while (done < sizeof *rsp) {
        n = recv(devmemd_fd, (char *)rsp + done, sizeof *rsp - done, 0);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            goto failed;
        }
        done += n;
    }
    if (rsp->status != DEVMEMD_ERR_OK || rsp->seq != req->seq) {
        return -1;
    }
    return 0;
failed:
    devmemd_close();
    return -1;
}

int devmemd_verbose(int n)
{
    devmemd_request_t req;
    memset(&req, 0, sizeof req);
    req.req = DEVMEMD_REQ_NOISE;
    req.data = n;
    return devmemd_req(&req, NULL);
}

static int devmemd_reset(void)
{
    devmemd_request_t req;
    memset(&req, 0, sizeof req);
    req.req = DEVMEMD_REQ_RESET;
    return devmemd_req(&req, NULL);
}

unsigned long devmemd_pagesize(void)
{
    devmemd_request_t req;
    devmemd_response_t rsp;
    memset(&req, 0, sizeof req);
    req.req = DEVMEMD_REQ_PAGE;
    if (devmemd_req(&req, &rsp) < 0) {
        return 0;
    }
    return rsp.data;
}

int devmemd_init(void)
{
    struct addrinfo hints, *ainfo;
    const char *address = getenv("DEVMEMD");
    const char *separator;
    char *port_end;
    long port;
    char host[256];
    size_t length;
    int rc;
    if (address == NULL || (separator = strchr(address, ':')) == NULL) {
        return -1;
    }
    port = strtol(separator + 1, &port_end, 10);
    if (port_end == separator + 1 || *port_end != '\0' || port < 1 || port > 65535) {
        return -1;
    }
    length = separator - address;
    if (length == 0 || length >= sizeof host) {
        return -1;
    }
    memcpy(host, address, length);
    host[length] = '\0';
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    if (getaddrinfo(host, separator + 1, &hints, &ainfo) != 0) {
        return -1;
    }
    devmemd_close();
    devmemd_fd = socket(ainfo->ai_family, ainfo->ai_socktype, ainfo->ai_protocol);
    rc = devmemd_fd < 0 ? -1 : connect(devmemd_fd, ainfo->ai_addr, ainfo->ai_addrlen);
    freeaddrinfo(ainfo);
    if (rc < 0 || devmemd_reset() < 0) {
        devmemd_close();
        return -1;
    }
    return 0;
}

int devmemd_close(void)
{
    if (devmemd_fd != -1) {
        int rc = close(devmemd_fd);
        devmemd_fd = -1;
        return rc < 0 ? -1 : 0;
    }
    return 0;
}


int devmemd_read32_checked(unsigned long addr, uint32_t *value)
{
    devmemd_request_t req;
    *value = 0;
    devmemd_response_t rsp;
    memset(&req, 0, sizeof req);
    req.req = DEVMEMD_REQ_READ;
    req.size = 4;
    req.phys_addr = addr;
    if (devmemd_req(&req, &rsp) < 0) {
        return -1;
    }
#if 0 
    fprintf(stderr, "  0x%08lx (%u) -> 0x%lx\n", addr, req.size, rsp.data);
#endif
    *value = rsp.data;
    return 0;
}

uint32_t devmemd_read32(unsigned long addr)
{
    uint32_t value;
    devmemd_read32_checked(addr, &value);
    return value;
}

int devmemd_read64_checked(unsigned long addr, uint64_t *value)
{
    devmemd_request_t req;
    *value = 0;
    devmemd_response_t rsp;
    memset(&req, 0, sizeof req);
    req.req = DEVMEMD_REQ_READ;
    req.size = 8;
    req.phys_addr = addr;
    if (devmemd_req(&req, &rsp) < 0) {
        return -1;
    }
    *value = rsp.data;
    return 0;
}

uint64_t devmemd_read64(unsigned long addr)
{
    uint64_t value;
    devmemd_read64_checked(addr, &value);
    return value;
}

int devmemd_write32(unsigned long addr, uint32_t data)
{
    devmemd_request_t req;
    memset(&req, 0, sizeof req);
    req.req = DEVMEMD_REQ_WRITE;
    req.size = 4;
    req.phys_addr = addr;
    req.data = data;
    return devmemd_req(&req, NULL);
}

int devmemd_write64(unsigned long addr, uint64_t data)
{
    devmemd_request_t req;
    memset(&req, 0, sizeof req);
    req.req = DEVMEMD_REQ_WRITE;
    req.size = 8;
    req.phys_addr = addr;
    req.data = data;
    return devmemd_req(&req, NULL);
}

#endif

/* end of cs_stub_devmemd.c */
