/*
 * Phoenix-RTOS
 *
 * libphoenix
 *
 * POSIX server - /dev/{zero,null}
 *
 * Copyright 2018, 2023 Phoenix Systems
 * Author: Jan Sikorski, Aleksander Kaminski
 *
 * This file is part of Phoenix-RTOS.
 *
 * %LICENSE%
 */


#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <sys/resource.h>
#include <sys/msg.h>
#include <sys/file.h>
#include <sys/threads.h>
#include <sys/list.h>
#include <sys/mman.h>
#include <poll.h>
#include <errno.h>
#include <string.h>
#include <fcntl.h>

#include "posixsrv_private.h"


static request_t *special_linkOp(object_t *o, request_t *r)
{
	posixsrv_object_ref(o);
	rq_setResponse(r, 0);
	return r;
}


static request_t *special_unlinkOp(object_t *o, request_t *r)
{
	posixsrv_object_put(o);
	rq_setResponse(r, 0);
	return r;
}


static request_t *special_devctlOp(object_t *o, request_t *r)
{
	unsigned long request;
	int err = -EINVAL;

	ioctl_unpack(&r->msg, &request, NULL);
	if (request == TCGETS) {
		err = -ENOTTY; /* handle isatty() correctly */
	}
	rq_setResponse(r, err);

	return r;
}


static request_t *special_nothingOp(object_t *o, request_t *r)
{
	return r;
}


static request_t *null_readOp(object_t *o, request_t *r)
{
	rq_setResponse(r, 0);
	return r;
}


static request_t *null_writeOp(object_t *o, request_t *r)
{
	rq_setResponse(r, r->msg.i.size);
	return r;
}


static request_t *full_writeOp(object_t *o, request_t *r)
{
	rq_setResponse(r, -ENOSPC);
	return r;
}


static request_t *zero_readOp(object_t *o, request_t *r)
{
	memset(r->msg.o.data, 0, r->msg.o.size);
	rq_setResponse(r, r->msg.o.size);
	return r;
}


static request_t *random_readOp(object_t *o, request_t *r)
{
	size_t len = r->msg.o.size;

	while (len > 0) {
		int randbuff[16];
		size_t chunk = (len > sizeof(randbuff)) ? sizeof(randbuff) : len;
		size_t limit = (chunk + sizeof(*randbuff) - 1) / sizeof(*randbuff);
		for (size_t i = 0; i < limit; ++i) {
			randbuff[i] = rand();
		}
		memcpy(r->msg.o.data, randbuff, chunk);
		len -= chunk;
	}

	rq_setResponse(r, r->msg.o.size);
	return r;
}


static request_t *null_getattrOp(object_t *o, request_t *r)
{
	int err = (r->msg.i.attr.type == atPollStatus) ? POLLOUT : -EINVAL;
	rq_setResponse(r, err);
	return r;
}


static request_t *zero_getattrOp(object_t *o, request_t *r)
{
	int err = (r->msg.i.attr.type == atPollStatus) ? POLLOUT : -EINVAL;
	rq_setResponse(r, err);
	return r;
}


static void special_releaseCb(object_t *o)
{
	free(o);
}


static const operations_t null_ops = {
	.handlers = { NULL },
	.open = special_nothingOp,
	.close = special_nothingOp,
	.read = null_readOp,
	.write = null_writeOp,
	.getattr = null_getattrOp,
	.truncate = special_nothingOp,
	.link = special_linkOp,
	.unlink = special_unlinkOp,
	.releaseCb = special_releaseCb,
	.devctl = special_devctlOp
};


static const operations_t zero_ops = {
	.handlers = { NULL },
	.open = special_nothingOp,
	.close = special_nothingOp,
	.read = zero_readOp,
	.write = null_writeOp,
	.getattr = zero_getattrOp,
	.link = special_linkOp,
	.unlink = special_unlinkOp,
	.releaseCb = special_releaseCb,
	.devctl = special_devctlOp
};


static const operations_t full_ops = {
	.handlers = { NULL },
	.open = special_nothingOp,
	.close = special_nothingOp,
	.read = zero_readOp,
	.write = full_writeOp,
	.getattr = zero_getattrOp,
	.link = special_linkOp,
	.unlink = special_unlinkOp,
	.releaseCb = special_releaseCb,
	.devctl = special_devctlOp
};


static const operations_t random_ops = {
	.handlers = { NULL },
	.open = special_nothingOp,
	.close = special_nothingOp,
	.read = random_readOp,
	.write = null_writeOp,
	.getattr = zero_getattrOp,
	.link = special_linkOp,
	.unlink = special_unlinkOp,
	.releaseCb = special_releaseCb,
	.devctl = special_devctlOp
};


static int special_createFile(const char *path, const operations_t *ops)
{
	object_t *o;
	int err;

	o = malloc(sizeof(*o));
	if (o == NULL) {
		return -ENOMEM;
	}

	err = posixsrv_object_create(o, ops);
	if (err < 0) {
		free(o);
		return err;
	}

	err = posixsrv_object_link(o, path);
	if (err < 0) {
		posixsrv_object_put(o);
		return err;
	}

	posixsrv_object_put(o);

	return 0;
}


int special_init(void)
{
	int err;

	err = special_createFile("/dev/null", &null_ops);
	if (err < 0) {
		return err;
	}

	err = special_createFile("/dev/zero", &zero_ops);
	if (err < 0) {
		return err;
	}

	srand(time(NULL));
	err = special_createFile("/dev/urandom", &random_ops);
	if (err < 0) {
		return err;
	}

	err = special_createFile("/dev/full", &full_ops);
	if (err < 0) {
		return err;
	}

	return 0;
}
