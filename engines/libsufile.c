/*
 * Copyright (c) 2026, Shanghai Biren Technology Co., Ltd. All rights reserved.
 *
 * License: GPLv2, see COPYING.
 *
 * libsufile engine
 *
 * fio I/O engine using the BIREN suFile API.
 *
 */

#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <sufile.h>
#include <supa.h>
#include <supa_runtime.h>
#include <pthread.h>

#include "../fio.h"
#include "../lib/pow2.h"
#include "../optgroup.h"
#include "../lib/memalign.h"
#include "gpuaccel.h"

struct fio_libsufile_data {
	SUfileDescr_t  sf_descr;
	SUfileHandle_t sf_handle;
};

static struct fio_option options[] = {
	{
		.name	  = "gpu_dev_ids",
		.lname	  = "libsufile engine gpu dev ids",
		.type	  = FIO_OPT_STR_STORE,
		.off1	  = offsetof(struct gpuaccel_options, gpu_ids),
		.help	  = "GPU IDs, one per subjob, separated by " GPU_ID_SEP,
		.category = FIO_OPT_C_ENGINE,
		.group	  = FIO_OPT_G_LIBSUFILE,
	},
	{
		.name	  = "supa_io",
		.lname	  = "libsufile io mode",
		.type	  = FIO_OPT_STR,
		.off1	  = offsetof(struct gpuaccel_options, io_mode),
		.help	  = "Type of I/O to use with SUPA",
		.def      = "sufile",
		.posval   = {
			    { .ival = "sufile",
			      .oval = IO_DIRECT,
			      .help = "libsufile biren-fs"
			    },
			    { .ival = "posix",
			      .oval = IO_POSIX,
			      .help = "POSIX I/O"
			    }
		},
		.category = FIO_OPT_C_ENGINE,
		.group	  = FIO_OPT_G_LIBSUFILE,
	},
	{
		.name	 = NULL,
	},
};



#define check_suparuntimecall(fn, rc)                             \
	do {                                                            \
		supaError_t res = fn;                                         \
		if (res != supaSuccess) {                                     \
			const char *str = supaGetErrorName(res);                    \
			log_err("supa runtime api call failed %s:%d : err=%d:%s\n", \
				#fn, __LINE__, res, str);                                 \
			rc = -1;                                                    \
		} else                                                        \
			rc = 0;                                                     \
	} while(0)

static const char *fio_libsufile_get_supa_error(SUfileError_t st)
{
	if (IS_SUFILE_ERR((int)st.err))
		return sufileop_status_error(st.err);
	return "unknown";
}

static int libsufile_driver_open(void)
{
	SUfileError_t status;

	status = suFileDriverOpen();
	if (status.err != SU_FILE_SUCCESS) {
		log_err("suFileDriverOpen: err=%d:%s\n", status.err,
			fio_libsufile_get_supa_error(status));
		return -1;
	}

	return 0;
}

static void libsufile_driver_close(void)
{
	suFileDriverClose();
}

static int libsufile_set_device(int gpu_id)
{
	int rc;

	check_suparuntimecall(supaSetDevice(gpu_id), rc);
	return rc;
}

static int libsufile_malloc(void **mem, size_t size)
{
	int rc;

	check_suparuntimecall(supaMalloc(mem, size), rc);
	return rc;
}

static int libsufile_free(void *mem)
{
	int rc;

	check_suparuntimecall(supaFree(mem), rc);
	return rc;
}

static int libsufile_memset(void *mem, int value, size_t size)
{
	int rc;

	check_suparuntimecall(supaMemset(mem, value, size), rc);
	return rc;
}

static int libsufile_memcpy(void *dst, const void *src, size_t size, int direction)
{
	int rc;
	enum supaMemcpyKind kind;

	switch (direction) {
	case MEMCPY_DIRECTION_H2D:
		kind = supaMemcpyHostToDevice;
		break;
	case MEMCPY_DIRECTION_D2H:
		kind = supaMemcpyDeviceToHost;
		break;
	default:
		return -1;
	}

	check_suparuntimecall(supaMemcpy(dst, src, size, kind), rc);
	return rc;
}

static int libsufile_stream_sync(void)
{
	int rc;

	check_suparuntimecall(supaStreamSynchronize(NULL), rc);
	return rc;
}

static int libsufile_file_handle_register(int fd, void **handle)
{
	struct fio_libsufile_data *fsd;
	SUfileError_t status;

	fsd = calloc(1, sizeof(*fsd));
	if (fsd == NULL)
		return ENOMEM;

	fsd->sf_descr.handle.fd = fd;
	fsd->sf_descr.type = SU_FILE_HANDLE_TYPE_OPAQUE_FD;
	status = suFileHandleRegister(&fsd->sf_handle, &fsd->sf_descr);
	if (status.err != SU_FILE_SUCCESS) {
		log_err("sufile register: err=%d:%s\n", status.err,
			fio_libsufile_get_supa_error(status));
		free(fsd);
		return EINVAL;
	}

	*handle = fsd;
	return 0;
}

static void libsufile_file_handle_deregister(void *handle)
{
	struct fio_libsufile_data *fsd = handle;

	suFileHandleDeregister(fsd->sf_handle);
	free(fsd);
}

static int libsufile_buf_register(void *mem, size_t size)
{
	SUfileError_t status;

	status = suFileBufRegister(mem, size, 0);
	if (status.err != SU_FILE_SUCCESS) {
		log_err("suFileBufRegister: err=%d:%s\n", status.err,
			fio_libsufile_get_supa_error(status));
		return -1;
	}

	return 0;
}

static void libsufile_buf_deregister(void *mem)
{
	suFileBufDeregister(mem);
}

static ssize_t libsufile_read(void *handle, void *mem, size_t size, unsigned long long offset, size_t mem_offset)
{
	struct fio_libsufile_data *fsd = handle;
	return suFileRead(fsd->sf_handle, mem, size, offset, mem_offset);
}

static ssize_t libsufile_write(void *handle, const void *mem, size_t size, unsigned long long offset, size_t mem_offset)
{
	struct fio_libsufile_data *fsd = handle;
	return suFileWrite(fsd->sf_handle, mem, size, offset, mem_offset);
}

static const char *libsufile_op_error_string(int error_code)
{
	return sufileop_status_error(error_code);
}

static int running = 0;
static int initialized = 0;
static pthread_mutex_t running_lock = PTHREAD_MUTEX_INITIALIZER;

static const struct gpuaccel_backend libsufile_backend = {
	.name = "sufile",
	.sync_after_posix_write_copy = 0,
	.sync_after_verify_read_copy = 0,
	.sync_after_memset = 0,
	.running = &running,
	.initialized = &initialized,
	.running_lock = &running_lock,
	.driver_open = libsufile_driver_open,
	.driver_close = libsufile_driver_close,
	.set_device = libsufile_set_device,
	.malloc = libsufile_malloc,
	.free = libsufile_free,
	.memset = libsufile_memset,
	.memcpy = libsufile_memcpy,
	.stream_sync = libsufile_stream_sync,
	.file_handle_register = libsufile_file_handle_register,
	.file_handle_deregister = libsufile_file_handle_deregister,
	.buf_register = libsufile_buf_register,
	.buf_deregister = libsufile_buf_deregister,
	.read = libsufile_read,
	.write = libsufile_write,
	.op_error_string = libsufile_op_error_string
};

static int fio_libsufile_init(struct thread_data *td)
{
	struct gpuaccel_options *o = td->eo;
	o->backend = &libsufile_backend;
	return fio_gpuaccel_init(td);
}

FIO_STATIC struct ioengine_ops ioengine = {
	.name                = "libsufile",
	.version             = FIO_IOOPS_VERSION,
	.init                = fio_libsufile_init,
	.queue               = fio_gpuaccel_queue,
	.get_file_size       = generic_get_file_size,
	.open_file           = fio_gpuaccel_open_file,
	.close_file          = fio_gpuaccel_close_file,
	.iomem_alloc         = fio_gpuaccel_iomem_alloc,
	.iomem_free          = fio_gpuaccel_iomem_free,
	.cleanup             = fio_gpuaccel_cleanup,
	.flags               = FIO_SYNCIO,
	.options             = options,
	.option_struct_size  = sizeof(struct gpuaccel_options)
};

void fio_init fio_libsufile_register(void)
{
	register_ioengine(&ioengine);
}

void fio_exit fio_libsufile_unregister(void)
{
	unregister_ioengine(&ioengine);
}
