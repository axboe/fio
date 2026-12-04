/*
 * io_uring engine
 *
 * IO engine using the new native Linux aio io_uring interface.
 *
 */
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <sys/time.h>
#include <sys/resource.h>

#include "../fio.h"
#include "../lib/pow2.h"
#include "../optgroup.h"
#include "../lib/memalign.h"
#include "../lib/fls.h"
#include "../lib/roundup.h"
#include "../verify.h"

#ifdef ARCH_HAVE_IOURING

#include "../lib/types.h"
#include "../os/linux/io_uring.h"
#include "cmdprio.h"
#include "zbd.h"
#include "nvme.h"
#include "bsg.h"
#include "dmabuf.h"
#ifdef CONFIG_UDMABUF
#include <linux/udmabuf.h>
#endif

#include <sys/stat.h>

#ifndef IO_INTEGRITY_CHK_GUARD
/* flags for integrity meta */
#define IO_INTEGRITY_CHK_GUARD		(1U << 0) /* enforce guard check */
#define IO_INTEGRITY_CHK_REFTAG		(1U << 1) /* enforce ref check */
#define IO_INTEGRITY_CHK_APPTAG		(1U << 2) /* enforce app check */
#endif /* IO_INTEGRITY_CHK_GUARD */

#ifndef FS_IOC_GETLBMD_CAP
/* Protection info capability flags */
#define	LBMD_PI_CAP_INTEGRITY		(1 << 0)
#define	LBMD_PI_CAP_REFTAG		(1 << 1)

/* Checksum types for Protection Information */
#define LBMD_PI_CSUM_NONE		0
#define LBMD_PI_CSUM_IP			1
#define LBMD_PI_CSUM_CRC16_T10DIF	2
#define LBMD_PI_CSUM_CRC64_NVME		4

/*
 * Logical block metadata capability descriptor
 * If the device does not support metadata, all the fields will be zero.
 * Applications must check lbmd_flags to determine whether metadata is
 * supported or not.
 */
struct logical_block_metadata_cap {
	/* Bitmask of logical block metadata capability flags */
	__u32	lbmd_flags;
	/*
	 * The amount of data described by each unit of logical block
	 * metadata
	 */
	__u16	lbmd_interval;
	/*
	 * Size in bytes of the logical block metadata associated with each
	 * interval
	 */
	__u8	lbmd_size;
	/*
	 * Size in bytes of the opaque block tag associated with each
	 * interval
	 */
	__u8	lbmd_opaque_size;
	/*
	 * Offset in bytes of the opaque block tag within the logical block
	 * metadata
	 */
	__u8	lbmd_opaque_offset;
	/* Size in bytes of the T10 PI tuple associated with each interval */
	__u8	lbmd_pi_size;
	/* Offset in bytes of T10 PI tuple within the logical block metadata */
	__u8	lbmd_pi_offset;
	/* T10 PI guard tag type */
	__u8	lbmd_guard_tag_type;
	/* Size in bytes of the T10 PI application tag */
	__u8	lbmd_app_tag_size;
	/* Size in bytes of the T10 PI reference tag */
	__u8	lbmd_ref_tag_size;
	/* Size in bytes of the T10 PI storage tag */
	__u8	lbmd_storage_tag_size;
	__u8	pad;
};

#define FS_IOC_GETLBMD_CAP			_IOWR(0x15, 2, struct logical_block_metadata_cap)
#endif /* FS_IOC_GETLBMD_CAP */

enum uring_cmd_type {
	FIO_URING_CMD_NVME = 1,
	FIO_URING_CMD_BSG,
};

enum uring_cmd_write_mode {
	FIO_URING_CMD_WMODE_WRITE = 0,
	FIO_URING_CMD_WMODE_UNCOR,
	FIO_URING_CMD_WMODE_ZEROES,
	FIO_URING_CMD_WMODE_VERIFY,
	FIO_URING_CMD_WMODE_ZONE_APPEND,
	FIO_URING_CMD_WMODE_LAST
};

#define WMODE_SPLIT_MAX	FIO_URING_CMD_WMODE_LAST

struct wmode_split_entry {
	uint8_t		opcode;
	uint32_t	cdw12_flag;
	unsigned int	perc;
};

enum uring_cmd_verify_mode {
	FIO_URING_CMD_VMODE_READ = 1,
	FIO_URING_CMD_VMODE_COMPARE,
};

enum uring_cmd_read_mode {
	FIO_URING_CMD_RMODE_READ = 0,
	FIO_URING_CMD_RMODE_PREFETCH,
};
/*
 * dmabuf exporter backing the pre-mapped IO buffers. Each of them has a
 * struct fio_dmabuf_ops, see fio_ioring_dmabuf_ops().
 */
enum uring_dmabuf_type {
	FIO_URING_DMABUF_NONE = 0,
	FIO_URING_DMABUF_UDMABUF,
	FIO_URING_DMABUF_ROCM,
};

struct io_sq_ring {
	unsigned *head;
	unsigned *tail;
	unsigned *ring_mask;
	unsigned *ring_entries;
	unsigned *flags;
	unsigned *array;
};

struct io_cq_ring {
	unsigned *head;
	unsigned *tail;
	unsigned *ring_mask;
	unsigned *ring_entries;
	struct io_uring_cqe *cqes;
};

struct ioring_mmap {
	void *ptr;
	size_t len;
};

struct ioring_data {
	int ring_fd;
	int enter_ring_fd;
	unsigned enter_extra_flags;

	struct io_u **io_u_index;
	char *md_buf;
	char *pi_attr;

	int *fds;

	struct io_sq_ring sq_ring;
	struct io_uring_sqe *sqes;
	struct iovec *iovecs;
	unsigned sq_ring_mask;

	struct io_cq_ring cq_ring;
	unsigned cq_ring_mask;

	int async_trim_fail;
	int queued;
	int cq_ring_off;
	unsigned iodepth;
	int prepped;

	struct ioring_mmap mmap[3];

	struct cmdprio cmdprio;

	uint8_t write_opcode;
	struct frand_state wmode_state;

	bool is_uring_cmd_eng;

	/* NVMe */
	struct nvme_dsm *dsm;
	uint32_t cdw12_flags[DDIR_RWDIR_CNT];
	struct nvme_cmd_ext_io_opts ext_opts;

	/* BSG */
	struct bsg_cmd *bc;
	bool fua[DDIR_RWDIR_CNT];
	enum bsg_write_mode wmode;
	enum bsg_read_mode rmode;

	/* dmabuf backed IO buffers and the files they are registered for */
	struct fio_dmabuf *dmabuf;
	int *dmabuf_target_fds;
	unsigned int nr_dmabuf_targets;
	bool dmabuf_sync_write;
	bool dmabuf_sync_read;
};

struct ioring_options {
	struct thread_data *td;
	unsigned int hipri;
	unsigned int readfua;
	unsigned int writefua;
	unsigned int deac;
	unsigned int write_mode;
	struct wmode_split_entry wmode_split[WMODE_SPLIT_MAX];
	unsigned int wmode_split_nr;
	unsigned int verify_mode;
	struct cmdprio_options cmdprio_options;
	unsigned int fixedbufs;
	unsigned int registerfiles;
	unsigned int sqpoll_thread;
	unsigned int sqpoll_set;
	unsigned int sqpoll_cpu;
	unsigned int nonvectored;
	unsigned int uncached;
	unsigned int nowait;
	unsigned int force_async;
	unsigned int md_per_io_size;
	unsigned int pi_act;
	unsigned int apptag;
	unsigned int apptag_mask;
	unsigned int prchk;
	char *pi_chk;
	enum uring_cmd_type cmd_type;
	unsigned int cdb_len;
	unsigned int verify_bytchk;
	unsigned int read_mode;
	enum uring_dmabuf_type dmabuf;
	unsigned int dmabuf_gpu_id;
};

static unsigned int enter_flags = IORING_ENTER_GETEVENTS;

static const int ddir_to_op[2][2] = {
	{ IORING_OP_READV, IORING_OP_READ },
	{ IORING_OP_WRITEV, IORING_OP_WRITE }
};

static const int fixed_ddir_to_op[2] = {
	IORING_OP_READ_FIXED,
	IORING_OP_WRITE_FIXED
};

static uint8_t wmode_str_to_opcode(const char *mode)
{
	if (!strcmp(mode, "write"))
		return nvme_cmd_write;
	if (!strcmp(mode, "uncor"))
		return nvme_cmd_write_uncor;
	if (!strcmp(mode, "zeroes"))
		return nvme_cmd_write_zeroes;
	if (!strcmp(mode, "verify"))
		return nvme_cmd_verify;
	if (!strcmp(mode, "zone_append"))
		return nvme_zns_cmd_append;
	return 0xff;
}

static int str_write_mode_cb(void *data, const char *str)
{
	struct ioring_options *o = data;
	char *s, *p, *tok;
	unsigned int total_perc = 0, perc_missing;
	int i = 0, j;

	/* Single-value: no ':' means single mode name */
	if (!strchr(str, ':')) {
		uint8_t op = wmode_str_to_opcode(str);

		if (op == 0xff) {
			log_err("fio: invalid write_mode value: %s\n", str);
			return 1;
		}

		if (op == nvme_cmd_write_uncor)
			o->write_mode = FIO_URING_CMD_WMODE_UNCOR;
		else if (op == nvme_cmd_write_zeroes)
			o->write_mode = FIO_URING_CMD_WMODE_ZEROES;
		else if (op == nvme_cmd_verify)
			o->write_mode = FIO_URING_CMD_WMODE_VERIFY;
		else if (op == nvme_zns_cmd_append)
			o->write_mode = FIO_URING_CMD_WMODE_ZONE_APPEND;
		else
			o->write_mode = FIO_URING_CMD_WMODE_WRITE;
		o->wmode_split_nr = 0;
		return 0;
	}

	/* Multi-value: e.g., --write_mode=write/60:zeroes/30:uncor/10 */
	s = strdup(str);
	p = s;
	while ((tok = strsep(&p, ":")) != NULL) {
		char *perc_str = strchr(tok, '/');
		unsigned int perc;
		uint8_t op;

		if (i >= WMODE_SPLIT_MAX) {
			log_err("fio: write_mode: too many entries (max %d)\n",
				WMODE_SPLIT_MAX);
			free(s);
			return 1;
		}

		if (!perc_str) {
			log_err("fio: write_mode: missing '/' in entry: %s\n", tok);
			free(s);
			return 1;
		}

		*perc_str++ = '\0';
		op = wmode_str_to_opcode(tok);
		if (op == 0xff) {
			log_err("fio: invalid write_mode value: %s\n", tok);
			free(s);
			return 1;
		}

		if (*perc_str) {
			int tmp = atoi(perc_str);

			if (tmp < 0) {
				log_err("fio: write_mode: percentage must not be negative: %s\n",
					perc_str);
				free(s);
				return 1;
			}

			perc = (unsigned int)tmp;
			total_perc += perc;
		} else {
			/* blank percentage: fill in evenly later */
			perc = -1U;
		}

		o->wmode_split[i].opcode = op;
		o->wmode_split[i].cdw12_flag = 0;
		o->wmode_split[i].perc = perc;
		i++;
	}
	free(s);

	if (i < 2) {
		log_err("fio: write_mode needs at least 2 entries\n");
		return 1;
	}

	if (total_perc > 100) {
		log_err("fio: write_mode percentages exceed 100%%\n");
		return 1;
	}

	/*
	 * Distribute the remaining percentage evenly among blank entries,
	 * matching bssplit behavior (e.g. write/50:zeroes/:uncor/ gives 25%
	 * each to zeroes and uncor).
	 */
	perc_missing = 0;
	for (j = 0; j < i; j++) {
		if (o->wmode_split[j].perc == -1U)
			perc_missing++;
	}

	if (perc_missing) {
		unsigned int fill = (100 - total_perc) / perc_missing;

		for (j = 0; j < i; j++) {
			if (o->wmode_split[j].perc == -1U)
				o->wmode_split[j].perc = fill;
		}
	} else if (total_perc != 100) {
		log_err("fio: write_mode percentages should add up to 100%%\n");
		return 1;
	}

	o->wmode_split_nr = i;
	o->write_mode = FIO_URING_CMD_WMODE_WRITE;
	return 0;
}

static int fio_ioring_sqpoll_cb(void *data, unsigned long long *val)
{
	struct ioring_options *o = data;

	o->sqpoll_cpu = *val;
	o->sqpoll_set = 1;
	return 0;
}

static struct fio_option options[] = {
	{
		.name	= "hipri",
		.lname	= "High Priority",
		.type	= FIO_OPT_STR_SET,
		.off1	= offsetof(struct ioring_options, hipri),
		.help	= "Use polled IO completions",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "readfua",
		.lname	= "Read fua flag support",
		.type	= FIO_OPT_BOOL,
		.off1	= offsetof(struct ioring_options, readfua),
		.help	= "Set FUA flag (force unit access) for all Read operations",
		.def	= "0",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "writefua",
		.lname	= "Write fua flag support",
		.type	= FIO_OPT_BOOL,
		.off1	= offsetof(struct ioring_options, writefua),
		.help	= "Set FUA flag (force unit access) for all Write operations",
		.def	= "0",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "write_mode",
		.lname	= "Write command type(s) with optional mix ratios",
		.type	= FIO_OPT_STR,
		.cb	= str_write_mode_cb,
		.help	= "Single: write|uncor|zeroes|verify|zone_append. "
			  "Mixed: mode/pct:mode/pct:... (e.g. write/60:zeroes/40). "
			  "Blank pct evenly splits the remainder (e.g. write/50:zeroes/:uncor/)",
		.def	= "write",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "verify_mode",
		.lname	= "Do verify based on the configured command (e.g., Read or Compare command)",
		.type	= FIO_OPT_STR,
		.off1	= offsetof(struct ioring_options, verify_mode),
		.help	= "Issue Read or Compare command in the verification phase",
		.def	= "read",
		.posval = {
			  { .ival = "read",
			    .oval = FIO_URING_CMD_VMODE_READ,
			    .help = "Issue Read commands in the verification phase"
			  },
			  { .ival = "compare",
			    .oval = FIO_URING_CMD_VMODE_COMPARE,
			    .help = "Issue Compare commands in the verification phase"
			  },
		},
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "fixedbufs",
		.lname	= "Fixed (pre-mapped) IO buffers",
		.type	= FIO_OPT_STR_SET,
		.off1	= offsetof(struct ioring_options, fixedbufs),
		.help	= "Pre map IO buffers",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "registerfiles",
		.lname	= "Register file set",
		.type	= FIO_OPT_STR_SET,
		.off1	= offsetof(struct ioring_options, registerfiles),
		.help	= "Pre-open/register files",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "sqthread_poll",
		.lname	= "Kernel SQ thread polling",
		.type	= FIO_OPT_STR_SET,
		.off1	= offsetof(struct ioring_options, sqpoll_thread),
		.help	= "Offload submission/completion to kernel thread",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "sqthread_poll_cpu",
		.lname	= "SQ Thread Poll CPU",
		.type	= FIO_OPT_INT,
		.cb	= fio_ioring_sqpoll_cb,
		.help	= "What CPU to run SQ thread polling on",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "nonvectored",
		.lname	= "Non-vectored",
		.type	= FIO_OPT_INT,
		.off1	= offsetof(struct ioring_options, nonvectored),
		.def	= "-1",
		.help	= "Use non-vectored read/write commands",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "uncached",
		.lname	= "Uncached",
		.type	= FIO_OPT_INT,
		.off1	= offsetof(struct ioring_options, uncached),
		.help	= "Use RWF_DONTCACHE for buffered read/writes",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "nowait",
		.lname	= "RWF_NOWAIT",
		.type	= FIO_OPT_BOOL,
		.off1	= offsetof(struct ioring_options, nowait),
		.help	= "Use RWF_NOWAIT for reads/writes",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "force_async",
		.lname	= "Force async",
		.type	= FIO_OPT_INT,
		.off1	= offsetof(struct ioring_options, force_async),
		.help	= "Set IOSQE_ASYNC every N requests",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "cmd_type",
		.lname	= "Uring cmd type",
		.type	= FIO_OPT_STR,
		.off1	= offsetof(struct ioring_options, cmd_type),
		.help	= "Specify uring-cmd type",
		.def	= "nvme",
		.posval = {
			  { .ival = "nvme",
			    .oval = FIO_URING_CMD_NVME,
			    .help = "Issue nvme-uring-cmd",
			  },
			  { .ival = "bsg",
			    .oval = FIO_URING_CMD_BSG,
			    .help = "Issue bsg-uring-cmd",
			  },
		},
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "cdb_len",
		.lname	= "SCSI CDB length",
		.type	= FIO_OPT_STR,
		.off1	= offsetof(struct ioring_options, cdb_len),
		.help	= "SCSI CDB length for bsg cmd_type (10, 16, or 32). "
			  "0 (default) auto-escalates to the smallest CDB that "
			  "fits the request's LBA and transfer length.",
		.def	= "0",
		.posval = {
			  { .ival = "0",
			    .oval = 0,
			    .help = "auto-escalates to the smallest CDB",
			  },
			  { .ival = "10",
			    .oval = 10,
			    .help = "CDB length 10",
			  },
			  { .ival = "16",
			    .oval = 16,
			    .help = "CDB length 16",
			  },
			  { .ival = "32",
			    .oval = 32,
			    .help = "CDB length 32",
			  },
		},
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "verify_bytchk",
		.lname	= "SCSI VERIFY BYTCHK field",
		.type	= FIO_OPT_STR,
		.off1	= offsetof(struct ioring_options, verify_bytchk),
		.help	= "BYTCHK field for write_mode=verify (bsg cmd_type only)",
		.def	= "0",
		.posval = {
			  { .ival = "0",
			    .oval = 0,
			    .help = "Medium verify",
			  },
			  { .ival = "1",
			    .oval = 1,
			    .help = "Full compare",
			  },
			  { .ival = "3",
			    .oval = 3,
			    .help = "Single-block compare",
			  },
		},
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "read_mode",
		.lname	= "Read command type",
		.type	= FIO_OPT_STR,
		.off1	= offsetof(struct ioring_options, read_mode),
		.help	= "Specify the read operation type (bsg cmd_type only)",
		.def	= "read",
		.posval = {
			  { .ival = "read",
			    .oval = FIO_URING_CMD_RMODE_READ,
			    .help = "Use Read commands for read operations",
			  },
			  { .ival = "prefetch",
			    .oval = FIO_URING_CMD_RMODE_PREFETCH,
			    .help = "Use Pre-Fetch commands for read operations",
			  },
		},
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	CMDPRIO_OPTIONS(struct ioring_options, FIO_OPT_G_IOURING),
	{
		.name	= "md_per_io_size",
		.lname	= "Separate Metadata Buffer Size per I/O",
		.type	= FIO_OPT_INT,
		.off1	= offsetof(struct ioring_options, md_per_io_size),
		.def	= "0",
		.help	= "Size of separate metadata buffer per I/O (Default: 0)",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "pi_act",
		.lname	= "Protection Information Action",
		.type	= FIO_OPT_BOOL,
		.off1	= offsetof(struct ioring_options, pi_act),
		.def	= "1",
		.help	= "Protection Information Action bit (pi_act=1 or pi_act=0)",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "pi_chk",
		.lname	= "Protection Information Check",
		.type	= FIO_OPT_STR_STORE,
		.off1	= offsetof(struct ioring_options, pi_chk),
		.def	= NULL,
		.help	= "Control of Protection Information Checking (pi_chk=GUARD,REFTAG,APPTAG)",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "apptag",
		.lname	= "Application Tag used in Protection Information",
		.type	= FIO_OPT_INT,
		.off1	= offsetof(struct ioring_options, apptag),
		.def	= "0x1234",
		.help	= "Application Tag used in Protection Information field (Default: 0x1234)",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "apptag_mask",
		.lname	= "Application Tag Mask",
		.type	= FIO_OPT_INT,
		.off1	= offsetof(struct ioring_options, apptag_mask),
		.def	= "0xffff",
		.help	= "Application Tag Mask used with Application Tag (Default: 0xffff)",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "deac",
		.lname	= "Deallocate bit for write zeroes command",
		.type	= FIO_OPT_BOOL,
		.off1	= offsetof(struct ioring_options, deac),
		.help	= "Set DEAC (deallocate) flag for write zeroes command",
		.def	= "0",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "dmabuf",
		.lname	= "Pre-mapped dma buffers",
		.type	= FIO_OPT_STR,
		.off1	= offsetof(struct ioring_options, dmabuf),
		.help	= "Back pre-mapped IO buffers with a dmabuf exporter",
		.def	= "none",
		.posval = {
			  { .ival = "none",
			    .oval = FIO_URING_DMABUF_NONE,
			    .help = "Do not use dmabuf-backed buffers"
			  },
			  { .ival = "udmabuf",
			    .oval = FIO_URING_DMABUF_UDMABUF,
			    .help = "Use udmabuf-backed dmabuf buffers"
			  },
			  { .ival = "rocm",
			    .oval = FIO_URING_DMABUF_ROCM,
			    .help = "Use AMD GPU memory exported by ROCm"
			  },
		},
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= "dmabuf_gpu_id",
		.lname	= "GPU for dmabuf IO buffers",
		.type	= FIO_OPT_INT,
		.off1	= offsetof(struct ioring_options, dmabuf_gpu_id),
		.help	= "ID of the GPU to allocate dmabuf IO buffers from",
		.def	= "0",
		.category = FIO_OPT_C_ENGINE,
		.group	= FIO_OPT_G_IOURING,
	},
	{
		.name	= NULL,
	},
};

static int io_uring_enter(struct ioring_data *ld, unsigned int to_submit,
			 unsigned int min_complete, unsigned int flags)
{
	flags |= ld->enter_extra_flags;
#ifdef FIO_ARCH_HAS_SYSCALL
	return __do_syscall6(__NR_io_uring_enter, ld->enter_ring_fd, to_submit,
				min_complete, flags, NULL, 0);
#else
	return syscall(__NR_io_uring_enter, ld->enter_ring_fd, to_submit,
			min_complete, flags, NULL, 0);
#endif
}

#ifndef BLOCK_URING_CMD_DISCARD
#define BLOCK_URING_CMD_DISCARD	_IO(0x12, 0)
#endif

#ifdef CONFIG_UDMABUF
struct udmabuf_data {
	int memfd;
};

static int fio_udmabuf_alloc(struct thread_data *td, struct fio_dmabuf *b,
			     size_t size)
{
	struct udmabuf_create create;
	struct udmabuf_data *ud;
	int memfd = -1, dmabuf_fd = -1, devfd = -1;
	void *p;

	size = (size + page_mask) & ~page_mask;

	ud = calloc(1, sizeof(*ud));
	if (!ud)
		return -1;

	devfd = open("/dev/udmabuf", O_RDWR);
	if (devfd < 0) {
		log_err("fio: failed to open /dev/udmabuf: %s\n",
			strerror(errno));
		free(ud);
		return -1;
	}

	memfd = memfd_create("fio-udmabuf", MFD_ALLOW_SEALING);
	if (memfd < 0) {
		log_err("fio: memfd_create failed: %s\n", strerror(errno));
		goto err;
	}

	if (fcntl(memfd, F_ADD_SEALS, F_SEAL_SHRINK) < 0) {
		log_err("fio: failed to seal memfd: %s\n", strerror(errno));
		goto err;
	}

	if (ftruncate(memfd, size) < 0) {
		log_err("fio: failed to size memfd to %llu bytes: %s\n",
			(unsigned long long) size, strerror(errno));
		goto err;
	}

	memset(&create, 0, sizeof(create));
	create.memfd = memfd;
	create.offset = 0;
	create.size = size;
	dmabuf_fd = ioctl(devfd, UDMABUF_CREATE, &create);
	if (dmabuf_fd < 0) {
		log_err("fio: UDMABUF_CREATE (size %llu) failed: %s\n",
			(unsigned long long) size, strerror(errno));
		goto err;
	}

	p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, dmabuf_fd, 0);
	if (p == MAP_FAILED) {
		log_err("fio: failed to mmap udmabuf: %s\n", strerror(errno));
		goto err;
	}

	close(devfd);
	ud->memfd = memfd;
	b->priv = ud;
	b->size = size;
	b->fd = dmabuf_fd;
	b->ptr = p;
	dprint(FD_MEM, "udmabuf dmabuf_fd=%d memfd=%d size=%llu ptr=%p\n",
	       dmabuf_fd, memfd, (unsigned long long) size, p);
	return 0;
err:
	if (dmabuf_fd >= 0)
		close(dmabuf_fd);
	if (memfd >= 0)
		close(memfd);
	close(devfd);
	free(ud);
	return -1;
}

static void fio_udmabuf_free(struct fio_dmabuf *b)
{
	struct udmabuf_data *ud = b->priv;

	munmap(b->ptr, b->size);
	close(b->fd);
	close(ud->memfd);
	free(ud);
}

static const struct fio_dmabuf_ops fio_udmabuf_ops = {
	.name	= "udmabuf",
	.alloc	= fio_udmabuf_alloc,
	.free	= fio_udmabuf_free,
};
#endif

static const struct fio_dmabuf_ops *
fio_ioring_dmabuf_ops(enum uring_dmabuf_type type)
{
	switch (type) {
#ifdef CONFIG_UDMABUF
	case FIO_URING_DMABUF_UDMABUF:
		return &fio_udmabuf_ops;
#endif
#ifdef CONFIG_ROCM_DMABUF
	case FIO_URING_DMABUF_ROCM:
		return &fio_rocm_dmabuf_ops;
#endif
	default:
		return NULL;
	}
}

/*
 * The kernel only takes dmabufs of under 4GiB that are a multiple of the page
 * size of the NVMe controller. Catch that here rather than have registration
 * fail with -EINVAL. The dmabuf can be larger than what was asked for.
 */
#define FIO_URING_DMABUF_MAX_SIZE	(1ULL << 32)

static int fio_ioring_check_dmabuf_size(struct fio_dmabuf *b)
{
	unsigned long long size = b->size;
	off_t end;

	end = lseek(b->fd, 0, SEEK_END);
	if (end > 0)
		size = end;

	if (size >= FIO_URING_DMABUF_MAX_SIZE) {
		log_err("fio: the dmabuf for the IO buffers is %llu bytes, "
			"it has to be under 4GiB. Lower iodepth or the block "
			"size.\n", size);
		return 1;
	}
	if (size & page_mask) {
		log_err("fio: the dmabuf for the IO buffers is %llu bytes, "
			"which is not a multiple of the page size\n", size);
		return 1;
	}

	return 0;
}

/*
 * iomem hooks. With dmabuf set, back td->orig_buffer with memory from the
 * dmabuf exporter so io_u buffers carved out of it can be registered with
 * io_uring as dmabuf-backed fixed buffers. With dmabuf=none, use malloc by
 * default.
 * Note:FIO_SKIPPABLE_IOMEM_ALLOC allows an explicit iomem= setting to override
 * these hooks and use fio's selected memory allocator instead.
 */
static int fio_ioring_iomem_alloc(struct thread_data *td, size_t total_mem)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	const struct fio_dmabuf_ops *ops;

	if (!o->dmabuf) {
		if (td->o.mem_type != MEM_MALLOC) {
			log_err("fio: io_uring: unexpected mem_type expected "
				"default malloc\n");
			return 1;
		}
		td->orig_buffer = malloc(total_mem);
		dprint(FD_MEM, "iouring malloc %llu %p\n",
		       (unsigned long long) total_mem, td->orig_buffer);
		return td->orig_buffer == NULL;
	}

	ops = fio_ioring_dmabuf_ops(o->dmabuf);
	if (!ops) {
		log_err("fio: the selected dmabuf exporter is not supported "
			"by this build\n");
		return 1;
	}

	/*
	 * The dmabuf is at least this large. Do not allocate one that will be
	 * refused, on a small machine that is enough to run out of memory.
	 */
	if (total_mem >= FIO_URING_DMABUF_MAX_SIZE) {
		log_err("fio: the IO buffers need a dmabuf of %llu bytes, it "
			"has to be under 4GiB. Lower iodepth or the block size.\n",
			(unsigned long long) total_mem);
		return 1;
	}

	ld->dmabuf = calloc(1, sizeof(*ld->dmabuf));
	if (!ld->dmabuf) {
		log_err("fio: failed to allocate dmabuf state\n");
		return 1;
	}
	ld->dmabuf->ops = ops;
	ld->dmabuf->fd = -1;
	ld->dmabuf->gpu_id = o->dmabuf_gpu_id;

	if (ops->alloc(td, ld->dmabuf, total_mem))
		goto err_free_dmabuf;
	if (fio_ioring_check_dmabuf_size(ld->dmabuf)) {
		ops->free(ld->dmabuf);
		goto err_free_dmabuf;
	}

	td->orig_buffer = ld->dmabuf->ptr;
	dprint(FD_MEM, "iouring dmabuf %s %llu %p\n", ops->name,
	       (unsigned long long) total_mem, td->orig_buffer);
	return 0;

err_free_dmabuf:
	free(ld->dmabuf);
	ld->dmabuf = NULL;
	return 1;
}

/*
 * For exporters where fio's buffer is a host shadow of the device memory:
 * copy the data of an IO to the device before a write is issued, or from the
 * device once a read has completed. These are only done if something looks
 * at the data, see fio_ioring_post_init(), and outside of the time accounted
 * as completion latency.
 */
static int fio_ioring_dmabuf_sync(struct thread_data *td, struct io_u *io_u,
				  size_t len, bool to_device)
{
	struct ioring_data *ld = td->io_ops_data;
	struct fio_dmabuf *b = ld->dmabuf;
	size_t offset = (char *) io_u->xfer_buf - (char *) b->ptr;

	return b->ops->sync(b, offset, len, to_device);
}

static void fio_ioring_close_dmabuf_targets(struct ioring_data *ld)
{
	unsigned int i;

	for (i = 0; i < ld->nr_dmabuf_targets; i++) {
		if (ld->dmabuf_target_fds[i] >= 0)
			close(ld->dmabuf_target_fds[i]);
	}
	free(ld->dmabuf_target_fds);
	ld->dmabuf_target_fds = NULL;
	ld->nr_dmabuf_targets = 0;
}

static void fio_ioring_iomem_free(struct thread_data *td)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;

	if (!o->dmabuf) {
		free(td->orig_buffer);
		td->orig_buffer = NULL;
		return;
	}

	if (ld && ld->dmabuf) {
		fio_ioring_close_dmabuf_targets(ld);
		ld->dmabuf->ops->free(ld->dmabuf);
		free(ld->dmabuf);
		ld->dmabuf = NULL;
	}
	td->orig_buffer = NULL;
}

/*
 * A dmabuf registered buffer is bound to the file it was registered against,
 * and each registration is a separate device attachment and DMA mapping of
 * the whole dmabuf. So register the dmabuf once per target file, in the
 * buffer table slot matching the file number, and let each IO address its
 * io_u buffer by offset.
 */
static int fio_ioring_register_dmabuf_buffers(struct thread_data *td,
					      struct ioring_data *ld)
{
	unsigned int i, nr = td->o.nr_files;
	struct io_uring_rsrc_register reg = {
		.nr = nr,
		.flags = IORING_RSRC_REGISTER_SPARSE,
	};
	struct io_uring_regbuf_desc rb;
	struct io_uring_rsrc_update2 up;
	struct fio_file *f;
	int *fds;
	int ret;

	ret = syscall(__NR_io_uring_register, ld->ring_fd,
		IORING_REGISTER_BUFFERS2, &reg, sizeof(reg));
	if (ret < 0) {
		log_err("fio: failed to register %u sparse buffers: %s\n",
			nr, strerror(errno));
		return ret;
	}

	fds = malloc(nr * sizeof(int));
	if (!fds) {
		errno = ENOMEM;
		return -1;
	}
	for (i = 0; i < nr; i++)
		fds[i] = -1;
	ld->dmabuf_target_fds = fds;
	ld->nr_dmabuf_targets = nr;

	/*
	 * The buffers are attached to the device that will DMA to/from them,
	 * so registration needs the target fds. Keep them, IO has to be
	 * issued against the very same open files.
	 */
	for_each_file(td, f, i) {
		if (f->fd == -1 && generic_open_file(td, f)) {
			log_err("fio: failed to open %s for dmabuf buffer "
				"registration\n", f->file_name);
			errno = EINVAL;
			return -1;
		}
		fds[i] = f->fd;
		f->fd = -1;

		memset(&rb, 0, sizeof(rb));
		rb.type = IO_REGBUF_TYPE_DMABUF;
		/* uaddr and size must be zero for IO_REGBUF_TYPE_DMABUF */
		rb.dmabuf_fd = ld->dmabuf->fd;
		rb.target_fd = fds[i];
		dprint(FD_IO, "iouring dmabuf reg[%u] tfd=%d dfd=%d\n",
		       i, rb.target_fd, rb.dmabuf_fd);

		memset(&up, 0, sizeof(up));
		up.flags = IORING_RSRC_UPDATE_EXTENDED;
		up.offset = i;
		up.data = (unsigned long long)(uintptr_t) &rb;
		up.nr = 1;

		ret = syscall(__NR_io_uring_register, ld->ring_fd,
			IORING_REGISTER_BUFFERS_UPDATE, &up, sizeof(up));
		if (ret == 1)
			continue;
		if (!ret)
			errno = EINVAL;

		ret = errno;
		log_err("fio: failed to register the dmabuf for %s: %s\n",
			f->file_name, strerror(ret));
		if (ret == EOPNOTSUPP)
			log_err("fio: dmabuf buffers need an NVMe block "
				"device that is neither a multipath nor a "
				"stacked device, and an exporter that supports "
				"dynamic importers\n");
		else if (ret == EINVAL)
			log_err("fio: the dmabuf may not be mapped to the "
				"device in page aligned segments\n");
		errno = ret;
		return -1;
	}

	return 0;
}

static void fio_ioring_prep_md(struct thread_data *td, struct io_u *io_u)
{
	struct ioring_data *ld = td->io_ops_data;
	struct io_uring_attr_pi *pi_attr = io_u->pi_attr;
	struct nvme_data *data = FILE_ENG_DATA(io_u->file);
	struct io_uring_sqe *sqe;

	sqe = &ld->sqes[io_u->index];

	sqe->attr_type_mask = IORING_RW_ATTR_FLAG_PI;
	sqe->attr_ptr = (__u64)(uintptr_t)pi_attr;
	pi_attr->addr = (__u64)(uintptr_t)io_u->mmap_data;

	if (pi_attr->flags & IO_INTEGRITY_CHK_REFTAG) {
		__u64 slba = get_slba(data, io_u->offset);
		pi_attr->seed = (__u32)slba;
	}
}

static int fio_ioring_prep(struct thread_data *td, struct io_u *io_u)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	struct fio_file *f = io_u->file;
	struct io_uring_sqe *sqe;

	sqe = &ld->sqes[io_u->index];

	if (o->registerfiles) {
		sqe->fd = f->engine_pos;
		sqe->flags = IOSQE_FIXED_FILE;
	} else {
		sqe->fd = f->fd;
		sqe->flags = 0;
	}

	if (io_u->ddir == DDIR_READ || io_u->ddir == DDIR_WRITE) {
		if (o->fixedbufs || o->dmabuf) {
			sqe->opcode = fixed_ddir_to_op[io_u->ddir];
			if (o->dmabuf)
				sqe->addr = ld->dmabuf->offset +
					    (unsigned long)io_u->xfer_buf -
					    (unsigned long)td->orig_buffer;
			else
				sqe->addr = (unsigned long) io_u->xfer_buf;
			sqe->len = io_u->xfer_buflen;
			if (o->dmabuf)
				sqe->buf_index = f->fileno;
			else
				sqe->buf_index = io_u->index;
		} else {
			struct iovec *iov = &ld->iovecs[io_u->index];

			/*
			 * Update based on actual io_u, requeue could have
			 * adjusted these
			 */
			iov->iov_base = io_u->xfer_buf;
			iov->iov_len = io_u->xfer_buflen;

			sqe->opcode = ddir_to_op[io_u->ddir][!!o->nonvectored];
			if (o->nonvectored) {
				sqe->addr = (unsigned long) iov->iov_base;
				sqe->len = iov->iov_len;
			} else {
				sqe->addr = (unsigned long) iov;
				sqe->len = 1;
			}
		}
		if (o->md_per_io_size)
			fio_ioring_prep_md(td, io_u);
		sqe->rw_flags = 0;
		if (!td->o.odirect && o->uncached)
			sqe->rw_flags |= RWF_DONTCACHE;
		if (o->nowait)
			sqe->rw_flags |= RWF_NOWAIT;
		if (td->o.oatomic && io_u->ddir == DDIR_WRITE)
			sqe->rw_flags |= RWF_ATOMIC;

		/*
		 * Since io_uring can have a submission context (sqthread_poll)
		 * that is different from the process context, we cannot rely on
		 * the IO priority set by ioprio_set() (options prio, prioclass,
		 * and priohint) to be inherited.
		 * td->ioprio will have the value of the "default prio", so set
		 * this unconditionally. This value might get overridden by
		 * fio_ioring_cmdprio_prep() if the option cmdprio_percentage or
		 * cmdprio_bssplit is used.
		 */
		sqe->ioprio = td->ioprio;
		sqe->off = io_u->offset;
	} else if (ddir_sync(io_u->ddir)) {
		/*
		 * SQEs are reused across io_u submissions. The kernel rejects
		 * fsync/sync_file_range with -EINVAL if addr, buf_index or
		 * splice_fd_in are set, or if fsync_flags (which aliases
		 * rw_flags) has bits other than IORING_FSYNC_DATASYNC. Clear
		 * anything a previous read/write may have left behind.
		 */
		sqe->ioprio = 0;
		sqe->addr = 0;
		sqe->buf_index = 0;
		sqe->splice_fd_in = 0;
		if (io_u->ddir == DDIR_SYNC_FILE_RANGE) {
			sqe->off = f->first_write;
			sqe->len = f->last_write - f->first_write;
			sqe->sync_range_flags = td->o.sync_file_range;
			sqe->opcode = IORING_OP_SYNC_FILE_RANGE;
		} else {
			sqe->off = 0;
			sqe->len = 0;
			sqe->fsync_flags = 0;
			if (io_u->ddir == DDIR_DATASYNC)
				sqe->fsync_flags |= IORING_FSYNC_DATASYNC;
			sqe->opcode = IORING_OP_FSYNC;
		}
	} else if (io_u->ddir == DDIR_TRIM) {
		sqe->opcode = IORING_OP_URING_CMD;
		sqe->addr = io_u->offset;
		sqe->addr3 = io_u->xfer_buflen;
		sqe->rw_flags = 0;
		sqe->len = sqe->off = 0;
		sqe->ioprio = 0;
		sqe->cmd_op = BLOCK_URING_CMD_DISCARD;
		sqe->__pad1 = 0;
		sqe->file_index = 0;
	}

	if (o->force_async && ++ld->prepped == o->force_async) {
		ld->prepped = 0;
		sqe->flags |= IOSQE_ASYNC;
	}

	sqe->user_data = (unsigned long) io_u;
	return 0;
}

static int fio_ioring_cmd_prep_write_split(struct thread_data *td,
				  struct nvme_uring_cmd *cmd,
				  struct io_u *io_u, struct iovec *iov)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	unsigned int rand = rand_between(&ld->wmode_state, 0, 99);
	unsigned int perc = 0;
	int i;

	for (i = 0; i < (int)o->wmode_split_nr; i++) {
		perc += o->wmode_split[i].perc;
		if (rand < perc) {
			uint8_t op = o->wmode_split[i].opcode;

			io_u_clear(td, io_u, IO_U_F_TRIMMED | IO_U_F_ZEROED | IO_U_F_ERRORED);
			if (op == nvme_cmd_write_zeroes) {
				if (o->deac)
					io_u_set(td, io_u, IO_U_F_TRIMMED);
				else
					io_u_set(td, io_u, IO_U_F_ZEROED);
			} else if (op == nvme_cmd_write_uncor) {
				io_u_set(td, io_u, IO_U_F_ERRORED);
			}

			dprint(FD_IO, "op selected %u\n", op);
			return fio_nvme_uring_cmd_prep(cmd, io_u, iov, NULL,
						       nvme_cmd_read, op, o->wmode_split[i].cdw12_flag);
		}
	}
	return -EINVAL;
}

static int fio_ioring_cmd_prep(struct thread_data *td, struct io_u *io_u)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	struct fio_file *f = io_u->file;
	struct io_uring_sqe *sqe;

	/* only supports nvme_uring_cmd and bsg_uring_cmd */
	if (o->cmd_type != FIO_URING_CMD_NVME && o->cmd_type != FIO_URING_CMD_BSG)
		return -EINVAL;

	if (io_u->ddir == DDIR_TRIM && td->io_ops->flags & FIO_ASYNCIO_SYNC_TRIM)
		return 0;

	sqe = &ld->sqes[(io_u->index) << 1];

	if (o->registerfiles) {
		sqe->fd = f->engine_pos;
		sqe->flags = IOSQE_FIXED_FILE;
	} else {
		sqe->fd = f->fd;
	}
	sqe->rw_flags = 0;
	if (!td->o.odirect && o->uncached)
		sqe->rw_flags |= RWF_DONTCACHE;
	if (o->nowait)
		sqe->rw_flags |= RWF_NOWAIT;

	sqe->opcode = IORING_OP_URING_CMD;
	sqe->user_data = (unsigned long) io_u;
	if (o->force_async && ++ld->prepped == o->force_async) {
		ld->prepped = 0;
		sqe->flags |= IOSQE_ASYNC;
	}
	if (o->fixedbufs) {
		sqe->uring_cmd_flags = IORING_URING_CMD_FIXED;
		sqe->buf_index = io_u->index;
	}

	if (o->cmd_type == FIO_URING_CMD_NVME) {
		struct nvme_uring_cmd *cmd;
		struct nvme_dsm *dsm;
		void *ptr = ld->dsm;
		unsigned int dsm_size;
		uint8_t read_opcode = nvme_cmd_read;

		if (o->nonvectored)
			sqe->cmd_op = NVME_URING_CMD_IO;
		else
			sqe->cmd_op = NVME_URING_CMD_IO_VEC;

		cmd = (struct nvme_uring_cmd *)sqe->cmd;
		dsm_size = sizeof(*ld->dsm) + td->o.num_range * sizeof(struct nvme_dsm_range);
		ptr += io_u->index * dsm_size;
		dsm = (struct nvme_dsm *)ptr;

		/*
		 * If READ command belongs to the verification phase and the
		 * verify_mode=compare, convert READ to COMPARE command.
		 */
		if (io_u->flags & IO_U_F_VER_LIST && io_u->ddir == DDIR_READ &&
				o->verify_mode == FIO_URING_CMD_VMODE_COMPARE) {
			populate_verify_io_u(td, io_u);
			read_opcode = nvme_cmd_compare;
			io_u_set(td, io_u, IO_U_F_VER_IN_DEV);
		}

		if (o->wmode_split_nr > 1 && io_u->ddir == DDIR_WRITE) {
			return fio_ioring_cmd_prep_write_split(td, cmd, io_u,
					o->nonvectored ? NULL : &ld->iovecs[io_u->index]);
		}

		/*
		 * Single write opcode case. Set these per write prep, like
		 * the split case above, rather than once at io_u init:
		 * __get_io_u() clears IO_U_F_TRIMMED on every io_u reuse, so
		 * a flag set at init time never survives to the write that
		 * needs it, and flagging at init time also leaves
		 * IO_U_F_ZEROED/IO_U_F_ERRORED set on io_us used for reads.
		 */
		if (io_u->ddir == DDIR_WRITE) {
			io_u_clear(td, io_u, IO_U_F_TRIMMED | IO_U_F_ZEROED | IO_U_F_ERRORED);
			if (ld->write_opcode == nvme_cmd_write_zeroes) {
				if (o->deac)
					io_u_set(td, io_u, IO_U_F_TRIMMED);
				else
					io_u_set(td, io_u, IO_U_F_ZEROED);
			} else if (ld->write_opcode == nvme_cmd_write_uncor) {
				io_u_set(td, io_u, IO_U_F_ERRORED);
			}
		}

		return fio_nvme_uring_cmd_prep(cmd, io_u,
				o->nonvectored ? NULL : &ld->iovecs[io_u->index],
				dsm, read_opcode, ld->write_opcode,
				ld->cdw12_flags[io_u->ddir]);
	} else {
		struct bsg_uring_cmd *cmd;

		sqe->len = io_u->xfer_buflen;
		cmd = (struct bsg_uring_cmd *)sqe->cmd;

		return fio_bsg_uring_cmd_prep(cmd, io_u, &ld->bc[io_u->index],
					      ld->fua[io_u->ddir], o->cdb_len,
					      ld->wmode, o->verify_bytchk,
					      ld->rmode);
	}
}

static void fio_ioring_validate_md(struct thread_data *td, struct io_u *io_u)
{
	struct nvme_data *data;
	struct ioring_options *o = td->eo;
	int ret;

	data = FILE_ENG_DATA(io_u->file);
	if (data->pi_type && (io_u->ddir == DDIR_READ) && !o->pi_act) {
		ret = fio_nvme_pi_verify(data, io_u);
		if (ret)
			io_u->error = -ret;
	}

	return;
}

static struct io_u *fio_ioring_event(struct thread_data *td, int event)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	struct io_uring_cqe *cqe;
	struct io_u *io_u;
	unsigned index;

	index = (event + ld->cq_ring_off) & ld->cq_ring_mask;

	cqe = &ld->cq_ring.cqes[index];
	io_u = (struct io_u *) (uintptr_t) cqe->user_data;

	if (ld->dmabuf_sync_read && io_u->ddir == DDIR_READ && cqe->res > 0 &&
	    cqe->res <= io_u->xfer_buflen &&
	    fio_ioring_dmabuf_sync(td, io_u, cqe->res, false)) {
		io_u->error = EIO;
		return io_u;
	}

	/* trim returns 0 on success */
	if (cqe->res == io_u->xfer_buflen ||
	    (io_u->ddir == DDIR_TRIM && !cqe->res)) {
		io_u->error = 0;
		if (io_u->ddir == DDIR_READ && o->md_per_io_size && !o->pi_act)
			fio_ioring_validate_md(td, io_u);
		return io_u;
	}

	if (io_u->ddir == DDIR_TRIM) {
		ld->async_trim_fail = 1;
		td->io_ops->flags |= FIO_ASYNCIO_SYNC_TRIM;
		td_set_ioengine_flags(td);
		cqe->res = 0;
	}
	if (cqe->res > io_u->xfer_buflen)
		io_u->error = -cqe->res;
	else
		io_u->resid = io_u->xfer_buflen - cqe->res;

	return io_u;
}

static struct io_u *fio_ioring_cmd_event(struct thread_data *td, int event)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	struct io_uring_cqe *cqe;
	struct io_u *io_u;
	struct nvme_data *data;
	unsigned index;
	int ret;

	index = (event + ld->cq_ring_off) & ld->cq_ring_mask;
	if (o->cmd_type == FIO_URING_CMD_NVME || o->cmd_type == FIO_URING_CMD_BSG)
		index <<= 1;

	cqe = &ld->cq_ring.cqes[index];
	io_u = (struct io_u *) (uintptr_t) cqe->user_data;

	io_u->error = cqe->res;
	if (io_u->error != 0)
		goto ret;

	if (o->cmd_type == FIO_URING_CMD_NVME) {
		data = FILE_ENG_DATA(io_u->file);
		if (data->pi_type && (io_u->ddir == DDIR_READ) && !o->pi_act) {
			ret = fio_nvme_pi_verify(data, io_u);
			if (ret)
				io_u->error = ret;
		}
	} else if (o->cmd_type == FIO_URING_CMD_BSG) {
		ret = cqe->big_cqe[0];
		if (ret) {
			/*
			* PRE-FETCH completes successfully with SCSI status
			* CONDITION_MET rather than GOOD; don't treat it as an error.
			*/
			if (ld->rmode == BSG_READ_MODE_PREFETCH &&
				io_u->ddir == DDIR_READ &&
				(ret & 0xff) == BSG_STAT_CONDITION_MET)
				ret &= ~0xff;
			io_u->error = ret;
		}
	}

ret:
	/*
	 * If IO_U_F_DEVICE_ERROR is not set, io_u->error will be parsed as an
	 * errno, otherwise device-specific error value (status value in CQE).
	 */
	if ((int)io_u->error > 0)
		io_u_set(td, io_u, IO_U_F_DEVICE_ERROR);
	else
		io_u_clear(td, io_u, IO_U_F_DEVICE_ERROR);
	io_u->error = abs((int)io_u->error);
	return io_u;
}

static char *fio_ioring_cmd_errdetails(struct thread_data *td,
				       struct io_u *io_u)
{
	struct ioring_options *o = td->eo;
#define MAXERRDETAIL 1024
#define MAXMSGCHUNK 128
	char *msg, msgchunk[MAXMSGCHUNK];

	if (!(io_u->flags & IO_U_F_DEVICE_ERROR))
		return NULL;

	msg = calloc(1, MAXERRDETAIL);
	strcpy(msg, "io_uring_cmd: ");

	snprintf(msgchunk, MAXMSGCHUNK, "%s: ", io_u->file->file_name);
	strlcat(msg, msgchunk, MAXERRDETAIL);

	if (o->cmd_type == FIO_URING_CMD_NVME) {
		unsigned int sct = (io_u->error >> 8) & 0x7;
		unsigned int sc = io_u->error & 0xff;

		strlcat(msg, "cq entry status (", MAXERRDETAIL);

		snprintf(msgchunk, MAXMSGCHUNK, "sct=0x%02x; ", sct);
		strlcat(msg, msgchunk, MAXERRDETAIL);

		snprintf(msgchunk, MAXMSGCHUNK, "sc=0x%02x)", sc);
		strlcat(msg, msgchunk, MAXERRDETAIL);
	} else if (o->cmd_type == FIO_URING_CMD_BSG) {
		unsigned int status = io_u->error & 0xff;
		unsigned int host_status = (io_u->error >> 16) & 0xff;
		if (status) {
			snprintf(msgchunk, MAXMSGCHUNK, "BSG SCSI Status: 0x%02x; ", status);
			strlcat(msg, msgchunk, MAXERRDETAIL);
		}
		if (host_status) {
			snprintf(msgchunk, MAXMSGCHUNK, "BSG Host Status: 0x%02x; ", host_status);
			strlcat(msg, msgchunk, MAXERRDETAIL);
		}
	} else {
		/* Print status code in generic */
		snprintf(msgchunk, MAXMSGCHUNK, "status=0x%x", io_u->error);
		strlcat(msg, msgchunk, MAXERRDETAIL);
	}

	return msg;
}

static unsigned fio_ioring_cqring_reap(struct thread_data *td, unsigned int max)
{
	struct ioring_data *ld = td->io_ops_data;
	struct io_cq_ring *ring = &ld->cq_ring;
	unsigned head = *ring->head;
	unsigned available = atomic_load_acquire(ring->tail) - head;

	if (!available)
		return 0;

	available = min(available, max);
	/*
	 * The CQ consumer index is advanced before the CQEs are actually read.
	 * This is generally unsafe, as it lets the kernel reuse the CQE slots.
	 * However, the CQ is sized large enough for the maximum iodepth and a
	 * new SQE won't be submitted until the CQE is processed, so the CQE
	 * slot won't actually be reused until it has been processed.
	 */
	atomic_store_relaxed(ring->head, head + available);
	return available;
}

static int fio_ioring_getevents(struct thread_data *td, unsigned int min,
				unsigned int max, const struct timespec *t)
{
	struct ioring_data *ld = td->io_ops_data;
	unsigned actual_min = td->o.iodepth_batch_complete_min == 0 ? 0 : min;
	struct ioring_options *o = td->eo;
	struct io_cq_ring *ring = &ld->cq_ring;
	unsigned events = 0;
	int r;

	ld->cq_ring_off = *ring->head;
	for (;;) {
		r = fio_ioring_cqring_reap(td, max - events);
		if (r) {
			events += r;
			if (events >= min)
				return events;

			if (actual_min != 0)
				actual_min -= r;
		}

		if (!o->sqpoll_thread) {
			r = io_uring_enter(ld, 0, actual_min, enter_flags);
			if (r < 0) {
				if (errno == EAGAIN || errno == EINTR)
					continue;
				r = -errno;
				td_verror(td, errno, "io_uring_enter");
				return r;
			}
		}
	}
}

static inline void fio_ioring_cmd_nvme_pi(struct thread_data *td,
					  struct io_u *io_u)
{
	struct ioring_data *ld = td->io_ops_data;
	struct nvme_uring_cmd *cmd;
	struct io_uring_sqe *sqe;

	if (io_u->ddir == DDIR_TRIM)
		return;

	sqe = &ld->sqes[(io_u->index) << 1];
	cmd = (struct nvme_uring_cmd *)sqe->cmd;

	fio_nvme_pi_fill(cmd, io_u, &ld->ext_opts);
}

static inline void fio_ioring_setup_pi(struct thread_data *td,
				      struct io_u *io_u)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	struct fio_file *f = io_u->file;

	if (io_u->ddir == DDIR_TRIM)
		return;

	if (o->cmd_type == FIO_URING_CMD_NVME) {
		fio_nvme_generate_guard(io_u, &ld->ext_opts);
	}
	else {
		td_verror(td, EINVAL, "wrong cmd_type");
		log_err("%s: This cmd_type does not support generate_guard\n", f->file_name);
	}
}

static inline void fio_ioring_cmdprio_prep(struct thread_data *td,
					   struct io_u *io_u)
{
	struct ioring_data *ld = td->io_ops_data;
	struct cmdprio *cmdprio = &ld->cmdprio;

	if (fio_cmdprio_set_ioprio(td, cmdprio, io_u))
		ld->sqes[io_u->index].ioprio = io_u->ioprio;
}

static enum fio_q_status fio_ioring_queue(struct thread_data *td,
					  struct io_u *io_u)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	struct io_sq_ring *ring = &ld->sq_ring;
	unsigned tail;

	fio_ro_check(td, io_u);

	/* should not hit... */
	if (ld->queued == td->o.iodepth)
		return FIO_Q_BUSY;

	/*
	 * For io_uring_cmd with verify_policy=fsynced, the flush must not be
	 * submitted while writes are still in flight. The NVMe device does
	 * not guarantee ordering between a flush and concurrent writes in its
	 * internal queue, so all prior writes must have completed at the
	 * device level before the flush is issued. Return BUSY to let fio
	 * drain in-flight ops; fio will retry the flush once the queue is
	 * empty.
	 *
	 * Use td->cur_depth > 1 (not io_issues vs io_blocks) because io_blocks
	 * only counts successful completions; errored I/Os never increment it,
	 * causing a permanent mismatch. cur_depth is decremented for both
	 * success and error completions. The flush io_u itself already holds
	 * one count when fio_ioring_queue() is called, so check > 1 to
	 * distinguish "only the flush is in-flight" from "writes still pending".
	 */
	if (ddir_sync(io_u->ddir) && ld->is_uring_cmd_eng &&
	    (td->o.verify_policy & VERIFY_POLICY_FSYNCED)) {
		if (td->cur_depth > 1)
			return FIO_Q_BUSY;
	}

	/*
	 * If this is a syncfs request, or if async trim has been tried and
	 * failed, punt to sync.
	 * */
	if (io_u->ddir == DDIR_SYNCFS ||
	    (io_u->ddir == DDIR_TRIM && ld->async_trim_fail)) {
		if (ld->queued)
			return FIO_Q_BUSY;

		if (io_u->ddir == DDIR_TRIM)
			do_io_u_trim(td, io_u);
		else
			do_io_u_sync(td, io_u);

		io_u_mark_submit(td, 1);
		io_u_mark_complete(td, 1);
		return FIO_Q_COMPLETED;
	}

	if (ld->dmabuf_sync_write && io_u->ddir == DDIR_WRITE &&
	    fio_ioring_dmabuf_sync(td, io_u, io_u->xfer_buflen, true)) {
		io_u->error = EIO;
		return FIO_Q_COMPLETED;
	}

	if (ld->cmdprio.mode != CMDPRIO_MODE_NONE)
		fio_ioring_cmdprio_prep(td, io_u);

	if (o->cmd_type == FIO_URING_CMD_NVME && ld->is_uring_cmd_eng)
		fio_ioring_cmd_nvme_pi(td, io_u);
	else if (o->md_per_io_size)
		fio_ioring_setup_pi(td, io_u);

	tail = *ring->tail;
	ring->array[tail & ld->sq_ring_mask] = io_u->index;
	atomic_store_release(ring->tail, tail + 1);

	ld->queued++;
	return FIO_Q_QUEUED;
}

static void fio_ioring_queued(struct thread_data *td, int start, int nr)
{
	struct ioring_data *ld = td->io_ops_data;
	struct timespec now;

	if (!fio_fill_issue_time(td))
		return;

	fio_gettime(&now, NULL);

	while (nr--) {
		struct io_sq_ring *ring = &ld->sq_ring;
		int index = ring->array[start & ld->sq_ring_mask];
		struct io_u *io_u = ld->io_u_index[index];

		memcpy(&io_u->issue_time, &now, sizeof(now));
		io_u_queued(td, io_u);

		start++;
	}

	/*
	 * only used for iolog
	 */
	if (td->o.read_iolog_file)
		memcpy(&td->last_issue, &now, sizeof(now));
}

static int fio_ioring_commit(struct thread_data *td)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	int ret;

	if (!ld->queued)
		return 0;

	/*
	 * Kernel side does submission. just need to check if the ring is
	 * flagged as needing a kick, if so, call io_uring_enter(). This
	 * only happens if we've been idle too long.
	 */
	if (o->sqpoll_thread) {
		struct io_sq_ring *ring = &ld->sq_ring;
		unsigned start = *ld->sq_ring.tail - ld->queued;
		unsigned flags;

		flags = atomic_load_relaxed(ring->flags);
		if (flags & IORING_SQ_NEED_WAKEUP)
			io_uring_enter(ld, ld->queued, 0,
					IORING_ENTER_SQ_WAKEUP);
		fio_ioring_queued(td, start, ld->queued);
		io_u_mark_submit(td, ld->queued);

		ld->queued = 0;
		return 0;
	}

	do {
		unsigned start = *ld->sq_ring.head;
		long nr = ld->queued;

		ret = io_uring_enter(ld, nr, 0, enter_flags);
		if (ret > 0) {
			fio_ioring_queued(td, start, ret);
			io_u_mark_submit(td, ret);

			ld->queued -= ret;
			ret = 0;
		} else if (!ret) {
			io_u_mark_submit(td, ret);
			continue;
		} else {
			if (errno == EAGAIN || errno == EINTR) {
				ret = fio_ioring_cqring_reap(td, ld->queued);
				if (ret)
					continue;
				/* Shouldn't happen */
				usleep(1);
				continue;
			}
			ret = -errno;
			td_verror(td, errno, "io_uring_enter submit");
			break;
		}
	} while (ld->queued);

	return ret;
}

static void fio_ioring_unmap(struct ioring_data *ld)
{
	int i;

	for (i = 0; i < FIO_ARRAY_SIZE(ld->mmap); i++)
		munmap(ld->mmap[i].ptr, ld->mmap[i].len);
	close(ld->ring_fd);
}

static void fio_ioring_cleanup(struct thread_data *td)
{
	struct ioring_data *ld = td->io_ops_data;

	if (ld) {
		if (!(td->flags & TD_F_CHILD))
			fio_ioring_unmap(ld);

		fio_cmdprio_cleanup(&ld->cmdprio);
		free(ld->io_u_index);
		free(ld->md_buf);
		free(ld->pi_attr);
		free(ld->iovecs);
		free(ld->fds);
		free(ld->dsm);
		free(ld->bc);
		/* ld->dmabuf is released by fio_ioring_iomem_free() */
		free(ld);
	}
}

static int fio_ioring_mmap(struct ioring_data *ld, struct io_uring_params *p)
{
	struct io_sq_ring *sring = &ld->sq_ring;
	struct io_cq_ring *cring = &ld->cq_ring;
	void *ptr;

	ld->mmap[0].len = p->sq_off.array + p->sq_entries * sizeof(__u32);
	ptr = mmap(0, ld->mmap[0].len, PROT_READ | PROT_WRITE,
			MAP_SHARED | MAP_POPULATE, ld->ring_fd,
			IORING_OFF_SQ_RING);
	ld->mmap[0].ptr = ptr;
	sring->head = ptr + p->sq_off.head;
	sring->tail = ptr + p->sq_off.tail;
	sring->ring_mask = ptr + p->sq_off.ring_mask;
	sring->ring_entries = ptr + p->sq_off.ring_entries;
	sring->flags = ptr + p->sq_off.flags;
	sring->array = ptr + p->sq_off.array;
	ld->sq_ring_mask = *sring->ring_mask;

	if (p->flags & IORING_SETUP_SQE128)
		ld->mmap[1].len = 2 * p->sq_entries * sizeof(struct io_uring_sqe);
	else
		ld->mmap[1].len = p->sq_entries * sizeof(struct io_uring_sqe);
	ld->sqes = mmap(0, ld->mmap[1].len, PROT_READ | PROT_WRITE,
				MAP_SHARED | MAP_POPULATE, ld->ring_fd,
				IORING_OFF_SQES);
	ld->mmap[1].ptr = ld->sqes;

	if (p->flags & IORING_SETUP_CQE32) {
		ld->mmap[2].len = p->cq_off.cqes +
					2 * p->cq_entries * sizeof(struct io_uring_cqe);
	} else {
		ld->mmap[2].len = p->cq_off.cqes +
					p->cq_entries * sizeof(struct io_uring_cqe);
	}
	ptr = mmap(0, ld->mmap[2].len, PROT_READ | PROT_WRITE,
			MAP_SHARED | MAP_POPULATE, ld->ring_fd,
			IORING_OFF_CQ_RING);
	ld->mmap[2].ptr = ptr;
	cring->head = ptr + p->cq_off.head;
	cring->tail = ptr + p->cq_off.tail;
	cring->ring_mask = ptr + p->cq_off.ring_mask;
	cring->ring_entries = ptr + p->cq_off.ring_entries;
	cring->cqes = ptr + p->cq_off.cqes;
	ld->cq_ring_mask = *cring->ring_mask;
	return 0;
}

static void fio_ioring_probe(struct thread_data *td)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	struct io_uring_probe *p;
	int ret;

	/* already set by user, don't touch */
	if (o->nonvectored != -1)
		return;

	/* default to off, as that's always safe */
	o->nonvectored = 0;

	p = calloc(1, sizeof(*p) + 256 * sizeof(struct io_uring_probe_op));
	if (!p)
		return;

	ret = syscall(__NR_io_uring_register, ld->ring_fd,
			IORING_REGISTER_PROBE, p, 256);
	if (ret < 0)
		goto out;

	if (IORING_OP_WRITE > p->ops_len)
		goto out;

	if ((p->ops[IORING_OP_READ].flags & IO_URING_OP_SUPPORTED) &&
	    (p->ops[IORING_OP_WRITE].flags & IO_URING_OP_SUPPORTED))
		o->nonvectored = 1;
out:
	free(p);
}

static int fio_ioring_queue_init(struct thread_data *td)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	struct io_uring_rsrc_update reg_ring_fd = {.offset = -1};
	int depth = ld->iodepth;
	struct io_uring_params p;
	int ret;

	memset(&p, 0, sizeof(p));

	if (o->hipri)
		p.flags |= IORING_SETUP_IOPOLL;
	if (o->sqpoll_thread) {
		p.flags |= IORING_SETUP_SQPOLL;
		if (o->sqpoll_set) {
			p.flags |= IORING_SETUP_SQ_AFF;
			p.sq_thread_cpu = o->sqpoll_cpu;
		}

		/*
		 * Submission latency for sqpoll_thread is just the time it
		 * takes to fill in the SQ ring entries, and any syscall if
		 * IORING_SQ_NEED_WAKEUP is set, we don't need to log that time
		 * separately.
		 */
		td->o.disable_slat = 1;
	}
	if (ld->is_uring_cmd_eng)
		p.flags |= IORING_SETUP_SQE128 | IORING_SETUP_CQE32;

	/*
	 * Clamp CQ ring size at our SQ ring size, we don't need more entries
	 * than that.
	 */
	p.flags |= IORING_SETUP_CQSIZE;
	p.cq_entries = depth;

	/*
	 * Setup COOP_TASKRUN as we don't need to get IPI interrupted for
	 * completing IO operations.
	 */
	p.flags |= IORING_SETUP_COOP_TASKRUN;

	/*
	 * io_uring is always a single issuer, and we can defer task_work
	 * runs until we reap events.
	 */
	p.flags |= IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN;

retry:
	ret = syscall(__NR_io_uring_setup, depth, &p);
	if (ret < 0) {
		if (errno == EINVAL && p.flags & IORING_SETUP_DEFER_TASKRUN) {
			p.flags &= ~IORING_SETUP_DEFER_TASKRUN;
			p.flags &= ~IORING_SETUP_SINGLE_ISSUER;
			goto retry;
		}
		if (errno == EINVAL && p.flags & IORING_SETUP_COOP_TASKRUN) {
			p.flags &= ~IORING_SETUP_COOP_TASKRUN;
			goto retry;
		}
		if (errno == EINVAL && p.flags & IORING_SETUP_CQSIZE) {
			p.flags &= ~IORING_SETUP_CQSIZE;
			goto retry;
		}
		return ret;
	}

	if (p.features & IORING_FEAT_NO_IOWAIT)
		enter_flags |= IORING_ENTER_NO_IOWAIT;
	ld->ring_fd = ld->enter_ring_fd = reg_ring_fd.data = ret;
	ld->enter_extra_flags = 0;
	ret = syscall(__NR_io_uring_register, ld->ring_fd,
		      IORING_REGISTER_RING_FDS, &reg_ring_fd, 1);
	if (ret > 0) {
		ld->enter_ring_fd = reg_ring_fd.offset;
		ld->enter_extra_flags = IORING_ENTER_REGISTERED_RING;
	}

	fio_ioring_probe(td);

	if (o->dmabuf && !(p.features & IORING_FEAT_REGBUF_TYPES)) {
		log_err("fio: this kernel does not support dmabuf registered "
			"buffers for io_uring, it has to be Linux 7.4 or "
			"later\n");
		errno = EOPNOTSUPP;
		return -1;
	}

	if (o->fixedbufs) {
		ret = syscall(__NR_io_uring_register, ld->ring_fd,
				IORING_REGISTER_BUFFERS, ld->iovecs, depth);
		if (ret < 0)
			return ret;
	} else if (o->dmabuf) {
		ret = fio_ioring_register_dmabuf_buffers(td, ld);
		if (ret < 0)
			return ret;
	}

	return fio_ioring_mmap(ld, &p);
}

static int fio_ioring_register_files(struct thread_data *td)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	struct fio_file *f;
	unsigned int i;
	int ret;

	ld->fds = calloc(td->o.nr_files, sizeof(int));

	for_each_file(td, f, i) {
		/*
		 * dmabuf buffers are bound to the files opened when they
		 * were registered, those are the ones to register here.
		 */
		if (o->dmabuf) {
			f->fd = ld->dmabuf_target_fds[i];
		} else {
			ret = generic_open_file(td, f);
			if (ret)
				goto err;
		}
		ld->fds[i] = f->fd;
		f->engine_pos = i;
	}

	ret = syscall(__NR_io_uring_register, ld->ring_fd,
			IORING_REGISTER_FILES, ld->fds, td->o.nr_files);
	if (ret) {
err:
		free(ld->fds);
		ld->fds = NULL;
	}

	/*
	 * Pretend the file is closed again, and really close it if we hit
	 * an error.
	 */
	for_each_file(td, f, i) {
		if (ret && !o->dmabuf) {
			int fio_unused ret2;
			ret2 = generic_close_file(td, f);
		} else
			f->fd = -1;
	}

	return ret;
}

static int fio_ioring_post_init(struct thread_data *td)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	struct io_u *io_u;
	int err, i;

	for (i = 0; i < td->o.iodepth; i++) {
		struct iovec *iov = &ld->iovecs[i];

		io_u = ld->io_u_index[i];
		iov->iov_base = io_u->buf;
		iov->iov_len = td_max_bs(td);
	}

	err = fio_ioring_queue_init(td);
	if (err) {
		int init_err = errno;

		if (init_err == ENOSYS)
			log_err("fio: your kernel doesn't support io_uring\n");
		td_verror(td, init_err, "io_queue_init");
		return 1;
	}

	memset(ld->sqes, 0, ld->iodepth * sizeof(*ld->sqes) << ld->is_uring_cmd_eng);

	if (ld->dmabuf && ld->dmabuf->ops->sync) {
		struct fio_dmabuf *b = ld->dmabuf;

		/*
		 * The IO buffers are a host shadow of the device memory.
		 * Copying costs submission time, so only do it per IO if the
		 * contents matter: writes if they are verified or the buffers
		 * are refilled, reads if they are verified. Otherwise writes
		 * send the initial contents of the buffers, copy them to the
		 * device once.
		 */
		if (td_write(td) && b->ops->sync(b, 0, b->size, true)) {
			td_verror(td, EIO, "dmabuf sync");
			return 1;
		}
		ld->dmabuf_sync_read = td->o.verify != VERIFY_NONE;
		ld->dmabuf_sync_write = td->o.verify != VERIFY_NONE ||
					(td->flags & TD_F_REFILL_BUFFERS);
	}

	if (o->registerfiles) {
		err = fio_ioring_register_files(td);
		if (err) {
			td_verror(td, errno, "ioring_register_files");
			return 1;
		}
	}

	return 0;
}

static void parse_prchk_flags(struct ioring_options *o)
{
	if (!o->pi_chk)
		return;

	if (strstr(o->pi_chk, "GUARD") != NULL)
		o->prchk = NVME_IO_PRINFO_PRCHK_GUARD;
	if (strstr(o->pi_chk, "REFTAG") != NULL)
		o->prchk |= NVME_IO_PRINFO_PRCHK_REF;
	if (strstr(o->pi_chk, "APPTAG") != NULL)
		o->prchk |= NVME_IO_PRINFO_PRCHK_APP;
}

static int fio_ioring_cmd_init(struct thread_data *td, struct ioring_data *ld)
{
	struct ioring_options *o = td->eo;
	int append, i;

	append = o->write_mode == FIO_URING_CMD_WMODE_ZONE_APPEND;
	for (i = 0; i < (int)o->wmode_split_nr; i++)
		append |= o->wmode_split[i].opcode == nvme_zns_cmd_append;

	if (append && td->o.zone_mode != ZONE_MODE_ZBD) {
		log_err("fio: io_uring_cmd with write_mode=zone_append "
			"requires zonemode=zbd\n");
		return 1;
	}

	if (o->cmd_type == FIO_URING_CMD_NVME) {
		if (o->read_mode != FIO_URING_CMD_RMODE_READ) {
			log_err("fio: read_mode is only supported with "
				"cmd_type=bsg\n");
			return 1;
		}
		if (td_write(td)) {
			if (o->wmode_split_nr > 1) {
				int i;

				init_rand_seed(&ld->wmode_state,
					       td->rand_seeds[FIO_RAND_WMODE_OFF],
					       false);
				for (i = 0; i < (int)o->wmode_split_nr; i++) {
					struct wmode_split_entry *e = &o->wmode_split[i];

					e->cdw12_flag = 0;
					if (e->opcode == nvme_cmd_write_zeroes && o->deac)
						e->cdw12_flag = 1 << 25;
					else if (e->opcode == nvme_cmd_write && o->writefua)
						e->cdw12_flag = 1 << 30;
				}
			} else {
				switch (o->write_mode) {
				case FIO_URING_CMD_WMODE_UNCOR:
					ld->write_opcode = nvme_cmd_write_uncor;
					break;
				case FIO_URING_CMD_WMODE_ZEROES:
					ld->write_opcode = nvme_cmd_write_zeroes;
					if (o->deac)
						ld->cdw12_flags[DDIR_WRITE] = 1 << 25;
					break;
				case FIO_URING_CMD_WMODE_VERIFY:
					ld->write_opcode = nvme_cmd_verify;
					break;
				case FIO_URING_CMD_WMODE_ZONE_APPEND:
					ld->write_opcode = nvme_zns_cmd_append;
					break;
				default:
					ld->write_opcode = nvme_cmd_write;
					break;
				}
			}
		}

		if (o->readfua)
			ld->cdw12_flags[DDIR_READ] = 1 << 30;
		if (o->writefua && o->wmode_split_nr <= 1)
			ld->cdw12_flags[DDIR_WRITE] = 1 << 30;
	} else if (o->cmd_type == FIO_URING_CMD_BSG) {
		ld->bc = calloc(td->o.iodepth, sizeof(struct bsg_cmd));

		if (td_write(td)) {
			if (o->write_mode != FIO_URING_CMD_WMODE_WRITE &&
			    o->write_mode != FIO_URING_CMD_WMODE_VERIFY) {
				log_err("Not Support Write mode in BSG io_uring_cmd\n");
				td_verror(td, EINVAL, "fio_ioring_cmd_init");
				return 1;
			}
			if (o->write_mode == FIO_URING_CMD_WMODE_VERIFY &&
			    o->writefua) {
				log_err("writefua is not supported "
					"with write_mode=verify for bsg\n");
				td_verror(td, EINVAL, "fio_ioring_cmd_init");
				return 1;
			}
			if (o->write_mode != FIO_URING_CMD_WMODE_VERIFY &&
			    o->verify_bytchk != 0) {
				log_err("verify_bytchk is only supported "
					"with write_mode=verify for bsg\n");
				td_verror(td, EINVAL, "fio_ioring_cmd_init");
				return 1;
			}
			if (o->write_mode == FIO_URING_CMD_WMODE_VERIFY)
				ld->wmode = BSG_WRITE_MODE_VERIFY;
			else
				ld->wmode = BSG_WRITE_MODE_WRITE;
		}
		if (td_read(td)) {
			if (o->read_mode == FIO_URING_CMD_RMODE_PREFETCH &&
			    o->readfua) {
				log_err("readfua is not supported "
					"with read_mode=prefetch for bsg\n");
				td_verror(td, EINVAL, "fio_ioring_cmd_init");
				return 1;
			}
			if (o->read_mode == FIO_URING_CMD_RMODE_PREFETCH &&
			    o->cdb_len == 32) {
				log_err("cdb_len=32 is not supported "
					"with read_mode=prefetch for bsg\n");
				td_verror(td, EINVAL, "fio_ioring_cmd_init");
				return 1;
			}
			if (o->read_mode == FIO_URING_CMD_RMODE_PREFETCH)
				ld->rmode = BSG_READ_MODE_PREFETCH;
			else
				ld->rmode = BSG_READ_MODE_READ;
		}

		if (o->readfua)
			ld->fua[DDIR_READ] = 1;
		if (o->writefua)
			ld->fua[DDIR_WRITE] = 1;
	}

	return 0;
}

static int fio_ioring_init(struct thread_data *td)
{
	struct ioring_options *o = td->eo;
	struct ioring_data *ld;
	struct nvme_dsm *dsm;
	void *ptr;
	unsigned int dsm_size;
	unsigned long long md_size;
	int ret, i;
	struct nvme_cmd_ext_io_opts *ext_opts;
	struct fio_file *f;

	/* sqthread submission requires registered files */
	if (o->sqpoll_thread)
		o->registerfiles = 1;

	if (o->registerfiles && td->o.nr_files != td->o.open_files) {
		log_err("fio: io_uring registered files require nr_files to "
			"be identical to open_files\n");
		return 1;
	}

	if (o->writefua && (td->o.verify_policy & VERIFY_POLICY_FSYNCED)) {
		log_err("fio: writefua=1 is incompatible with verify_policy=fsynced. "
			"FUA writes are individually committed to storage media "
			"and do not require fsync coverage tracking. "
			"Use verify_policy=completed(default) instead.\n");
		return 1;
	}

	if (o->dmabuf) {
		if (td->io_ops->prep == fio_ioring_cmd_prep) {
			log_err("fio: dmabuf is not supported in "
				"io_uring_cmd mode\n");
			return 1;
		}
		if (!td->o.odirect) {
			log_err("fio: dmabuf requires direct=1\n");
			return 1;
		}
		if (o->hipri) {
			log_err("fio: dmabuf cannot be combined with hipri, "
				"the kernel does not support dmabuf buffers "
				"on polled rings\n");
			return 1;
		}
		for_each_file(td, f, i) {
			if (f->filetype == FIO_TYPE_BLOCK)
				continue;
			log_err("fio: dmabuf requires NVMe block devices, %s "
				"is not a block device\n", f->file_name);
			return 1;
		}
		/*
		 * Both register the fixed buffer table, and dmabuf needs to
		 * own the IO buffer allocation so that the io_u buffers fio
		 * fills and verifies are the ones the device DMAs to/from.
		 */
		if (o->fixedbufs) {
			log_err("fio: dmabuf and fixedbufs are mutually "
				"exclusive\n");
			return 1;
		}
		if (fio_option_is_set(&td->o, mem_type)) {
			log_err("fio: dmabuf cannot be combined with "
				"mem/iomem\n");
			return 1;
		}
	}

	ld = calloc(1, sizeof(*ld));

	ld->is_uring_cmd_eng = (td->io_ops->prep == fio_ioring_cmd_prep);

	/*
	 * The internal io_uring queue depth must be a power-of-2, as that's
	 * how the ring interface works. So round that up, in case the user
	 * set iodepth isn't a power-of-2. Leave the fio depth the same, as
	 * not to be driving too much of an iodepth, if we did round up.
	 */
	ld->iodepth = roundup_pow2(td->o.iodepth);

	/* io_u index */
	ld->io_u_index = calloc(td->o.iodepth, sizeof(struct io_u *));

	if (!ld->is_uring_cmd_eng && o->md_per_io_size) {
		if (o->apptag_mask != 0xffff) {
			log_err("fio: io_uring with metadata requires an apptag_mask of 0xffff\n");
			free(ld->io_u_index);
			free(ld);
			return 1;
		}
	}

	/*
	 * metadata buffer
	 * We are only supporting iomem=malloc / mem=malloc as of now.
	 */
	if (o->md_per_io_size && (!ld->is_uring_cmd_eng ||
	    (ld->is_uring_cmd_eng && o->cmd_type == FIO_URING_CMD_NVME))) {
		md_size = (unsigned long long) o->md_per_io_size
				* (unsigned long long) td->o.iodepth;
		md_size += page_mask + td->o.mem_align;
		if (td->o.mem_align && td->o.mem_align > page_size)
			md_size += td->o.mem_align - page_size;
		ld->md_buf = malloc(md_size);
		if (!ld->md_buf) {
			free(ld->io_u_index);
			free(ld);
			return 1;
		}

		if (!ld->is_uring_cmd_eng) {
			ld->pi_attr = calloc(ld->iodepth, sizeof(struct io_uring_attr_pi));
			if (!ld->pi_attr) {
				free(ld->io_u_index);
				free(ld->md_buf);
				free(ld);
				return 1;
			}
		}

	}
	if ((ld->is_uring_cmd_eng && o->cmd_type == FIO_URING_CMD_NVME) ||
			!ld->is_uring_cmd_eng) {
		parse_prchk_flags(o);
		ext_opts = &ld->ext_opts;
		if (o->pi_act)
			ext_opts->io_flags |= NVME_IO_PRINFO_PRACT;
		ext_opts->io_flags |= o->prchk;
		ext_opts->apptag = o->apptag;
		ext_opts->apptag_mask = o->apptag_mask;
	}

	ld->iovecs = calloc(ld->iodepth, sizeof(struct iovec));

	td->io_ops_data = ld;

	ret = fio_cmdprio_init(td, &ld->cmdprio, &o->cmdprio_options);
	if (ret) {
		td_verror(td, EINVAL, "fio_ioring_init");
		return 1;
	}

	/*
	 * For io_uring_cmd, trims are async operations unless we are operating
	 * in zbd mode where trim means zone reset.
	 */
	if (td_trim(td) && td->o.zone_mode == ZONE_MODE_ZBD &&
	    ld->is_uring_cmd_eng) {
		td->io_ops->flags |= FIO_ASYNCIO_SYNC_TRIM;
	} else if (o->cmd_type == FIO_URING_CMD_NVME) {
		dsm_size = sizeof(*ld->dsm);
		dsm_size += td->o.num_range * sizeof(struct nvme_dsm_range);
		ld->dsm = calloc(td->o.iodepth, dsm_size);
		ptr = ld->dsm;
		for (i = 0; i < td->o.iodepth; i++) {
			dsm = (struct nvme_dsm *)ptr;
			dsm->nr_ranges = td->o.num_range;
			ptr += dsm_size;
		}
	}

	if (ld->is_uring_cmd_eng)
		return fio_ioring_cmd_init(td, ld);
	return 0;
}

static int fio_ioring_io_u_init(struct thread_data *td, struct io_u *io_u)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;
	char *p;

	ld->io_u_index[io_u->index] = io_u;

	p = PTR_ALIGN(ld->md_buf, page_mask) + td->o.mem_align;
	p += o->md_per_io_size * io_u->index;
	io_u->mmap_data = p;

	if ((ld->is_uring_cmd_eng && o->cmd_type == FIO_URING_CMD_NVME) ||
			!ld->is_uring_cmd_eng) {
		struct nvme_pi_data *pi_data;
		char *q;

		if (ld->pi_attr) {
			struct io_uring_attr_pi *pi_attr;

			q = ld->pi_attr;
			q += (sizeof(struct io_uring_attr_pi) * io_u->index);
			io_u->pi_attr = q;

			pi_attr = io_u->pi_attr;
			pi_attr->len = o->md_per_io_size;
			pi_attr->app_tag = o->apptag;
			pi_attr->flags = 0;
			if (o->prchk & NVME_IO_PRINFO_PRCHK_GUARD)
				pi_attr->flags |= IO_INTEGRITY_CHK_GUARD;
			if (o->prchk & NVME_IO_PRINFO_PRCHK_REF)
				pi_attr->flags |= IO_INTEGRITY_CHK_REFTAG;
			if (o->prchk & NVME_IO_PRINFO_PRCHK_APP)
				pi_attr->flags |= IO_INTEGRITY_CHK_APPTAG;
		}

		if (!o->pi_act) {
			pi_data = calloc(1, sizeof(*pi_data));
			pi_data->io_flags |= o->prchk;
			pi_data->apptag_mask = o->apptag_mask;
			pi_data->apptag = o->apptag;
			io_u->engine_data = pi_data;
		}
	}

	return 0;
}

static void fio_ioring_io_u_free(struct thread_data *td, struct io_u *io_u)
{
	free(io_u->engine_data);
	io_u->engine_data = NULL;
}

static int fio_get_pi_info(struct fio_file *f, struct nvme_data *data)
{
	struct logical_block_metadata_cap md_cap;
	int ret;
	int fd, err = 0;

	fd = open(f->file_name, O_RDONLY);
	if (fd < 0)
		return -errno;

	ret = ioctl(fd, FS_IOC_GETLBMD_CAP, &md_cap);
	if (ret < 0) {
		err = -errno;
		log_err("%s: failed to query protection information capabilities; error %d\n", f->file_name, errno);
		goto out;
	}

	if (!(md_cap.lbmd_flags & LBMD_PI_CAP_INTEGRITY)) {
		log_err("%s: Protection information not supported\n", f->file_name);
		err = -ENOTSUP;
		goto out;
	}

	/* Currently we don't support storage tags */
	if (md_cap.lbmd_storage_tag_size) {
		log_err("%s: Storage tag not supported\n", f->file_name);
		err = -ENOTSUP;
		goto out;
	}

	data->lba_size = md_cap.lbmd_interval;
	data->lba_shift = ilog2(data->lba_size);
	data->ms = md_cap.lbmd_size;
	data->pi_size = md_cap.lbmd_pi_size;
	data->pi_loc = !(md_cap.lbmd_pi_offset);

	/* Assume Type 1 PI if reference tags supported */
	if (md_cap.lbmd_flags & LBMD_PI_CAP_REFTAG)
		data->pi_type = NVME_NS_DPS_PI_TYPE1;
	else
		data->pi_type = NVME_NS_DPS_PI_TYPE3;

	switch (md_cap.lbmd_guard_tag_type) {
	case LBMD_PI_CSUM_CRC16_T10DIF:
		data->guard_type = NVME_NVM_NS_16B_GUARD;
		break;
	case LBMD_PI_CSUM_CRC64_NVME:
		data->guard_type = NVME_NVM_NS_64B_GUARD;
		break;
	default:
		log_err("%s: unsupported checksum type %d\n", f->file_name,
				md_cap.lbmd_guard_tag_type);
		err = -ENOTSUP;
		goto out;
	}

out:
	close(fd);
	return err;
}

static inline int fio_ioring_open_file_md(struct thread_data *td, struct fio_file *f)
{
	int ret = 0;
	struct nvme_data *data = NULL;

	data = FILE_ENG_DATA(f);
	if (data == NULL) {
		data = calloc(1, sizeof(struct nvme_data));
		ret = fio_get_pi_info(f, data);
		if (ret) {
			free(data);
			return ret;
		}

		FILE_SET_ENG_DATA(f, data);
	}

	return ret;
}

static int fio_ioring_open_file(struct thread_data *td, struct fio_file *f)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;

	if (o->md_per_io_size) {
		/*
		 * This will be a no-op when called by the io_uring_cmd
		 * ioengine because engine data has already been collected by
		 * the time this call is made
		 */
		int ret = fio_ioring_open_file_md(td, f);
		if (ret)
			return ret;
	}

	/*
	 * cannot use the generic_open_file routine as it will open a different fd
	 * that would fail, since for dmabuf path we bind the buffers to struct file
	 * from the original fd used at registration time while issuing
	 * IORING_REGISTER_BUFFER_UPDATE syscall. Hence use the real fd that was opened
	 * once at registration time and therefore bypassing the standard file
	 * handling routine is needed for correctness for this case.
	 */
	if (ld && o->dmabuf) {
		f->fd = ld->dmabuf_target_fds[f->fileno];
		return 0;
	}

	if (!ld || !o->registerfiles)
		return generic_open_file(td, f);

	f->fd = ld->fds[f->engine_pos];
	return 0;
}

static int verify_params(struct thread_data *td, struct nvme_data *data,
			 struct fio_file *f, enum fio_ddir ddir)
{
	struct ioring_options *o = td->eo;
	unsigned int lba_size;

	lba_size = data->lba_ext ? data->lba_ext : data->lba_size;
	if (td->o.min_bs[ddir] % lba_size || td->o.max_bs[ddir] % lba_size) {
		if (data->lba_ext) {
			log_err("%s: block size must be a multiple of %u "
				"(LBA data size + Metadata size)\n", f->file_name, lba_size);
			if (td->o.min_bs[ddir] == td->o.max_bs[ddir] &&
			    !(td->o.min_bs[ddir] % data->lba_size)) {
				/* fixed block size is actually a multiple of LBA data size */
				unsigned long long suggestion = lba_size *
					(td->o.min_bs[ddir] / data->lba_size);
				log_err("Did you mean to use a block size of %llu?\n", suggestion);
			}
		} else {
			log_err("%s: block size must be a multiple of LBA data size\n",
				f->file_name);
		}
		td_verror(td, EINVAL, "fio_ioring_cmd_open_file");
		return 1;
	}
	if (data->ms && !data->lba_ext && ddir != DDIR_TRIM &&
	    (o->md_per_io_size < ((td->o.max_bs[ddir] / data->lba_size) * data->ms))) {
		log_err("%s: md_per_io_size should be at least %llu bytes\n",
			f->file_name,
			((td->o.max_bs[ddir] / data->lba_size) * data->ms));
		td_verror(td, EINVAL, "fio_ioring_cmd_open_file");
		return 1;
	}

	return 0;
}

static int fio_ioring_open_nvme(struct thread_data *td, struct fio_file *f)
{
	struct ioring_options *o = td->eo;
	struct nvme_data *data = NULL;
	__u64 nlba = 0;
	int ret;

	/* Store the namespace-id and lba size. */
	data = FILE_ENG_DATA(f);
	if (data == NULL) {
		data = calloc(1, sizeof(struct nvme_data));
		ret = fio_nvme_get_info(f, &nlba, o->pi_act, data);
		if (ret) {
			free(data);
			return ret;
		}

		FILE_SET_ENG_DATA(f, data);
	}

	for_each_rw_ddir(ddir) {
		ret = verify_params(td, data, f, ddir);
		if (ret)
			return ret;
	}

	/*
	 * For extended logical block sizes we cannot use verify when
	 * end to end data protection checks are enabled, as the PI
	 * section of data buffer conflicts with verify.
	 */
	if (data->ms && data->pi_type && data->lba_ext &&
	    td->o.verify != VERIFY_NONE) {
		log_err("%s: for extended LBA, verify cannot be used when E2E "
			"data protection is enabled\n", f->file_name);
		td_verror(td, EINVAL, "fio_ioring_cmd_open_file");
		return 1;
	}

	if ((o->write_mode != FIO_URING_CMD_WMODE_WRITE || o->wmode_split_nr > 1) &&
	    !td_write(td)) {
		log_err("%s: 'readwrite=|rw=' has no write\n", f->file_name);
		td_verror(td, EINVAL, "fio_ioring_cmd_open_file");
		return 1;
	}

	return 0;
}

static int fio_ioring_cmd_open_file(struct thread_data *td, struct fio_file *f)
{
	struct ioring_options *o = td->eo;

	if (o->cmd_type == FIO_URING_CMD_NVME) {
		int ret;

		ret = fio_ioring_open_nvme(td, f);
		if (ret)
			return ret;
	} else if (o->cmd_type == FIO_URING_CMD_BSG) {
		struct bsg_data *data;
		unsigned int bs = 0;
		unsigned long long last_lba = 0;
		int ret;

		data = FILE_ENG_DATA(f);
		if (data == NULL) {
			ret = fio_bsg_uring_cmd_read_capacity(td, &bs, &last_lba);
			if (ret) {
				return ret;
			}
			data = calloc(1, sizeof(struct bsg_data));
			data->bs = bs;
			FILE_SET_ENG_DATA(f, data);
		}
	}

	return fio_ioring_open_file(td, f);
}

static int fio_ioring_close_file(struct thread_data *td, struct fio_file *f)
{
	struct ioring_data *ld = td->io_ops_data;
	struct ioring_options *o = td->eo;

	if (!ld || !o->registerfiles) {
		if (ld && o->dmabuf) {
			/* actual close deferred to iomem_free to keep target_file alive */
			f->fd = -1;
			return 0;
		}
		return generic_close_file(td, f);
	}

	f->fd = -1;
	return 0;
}

static int fio_ioring_cmd_close_file(struct thread_data *td,
				     struct fio_file *f)
{
	struct ioring_options *o = td->eo;

	if (o->cmd_type == FIO_URING_CMD_NVME || o->cmd_type == FIO_URING_CMD_BSG) {
		free(FILE_ENG_DATA(f));
		FILE_SET_ENG_DATA(f, NULL);
	} else {
		log_err("%s: This cmd_type does not support\n", f->file_name);
	}

	return fio_ioring_close_file(td, f);
}

static int fio_ioring_cmd_get_file_size(struct thread_data *td,
					struct fio_file *f)
{
	struct ioring_options *o = td->eo;

	if (fio_file_size_known(f))
		return 0;

	if (o->cmd_type == FIO_URING_CMD_NVME) {
		struct nvme_data *data = NULL;
		__u64 nlba = 0;
		int ret;

		data = calloc(1, sizeof(struct nvme_data));
		ret = fio_nvme_get_info(f, &nlba, o->pi_act, data);
		if (ret) {
			free(data);
			return ret;
		}

		if (data->lba_ext)
			f->real_file_size = data->lba_ext * nlba;
		else
			f->real_file_size = data->lba_size * nlba;
		fio_file_set_size_known(f);

		FILE_SET_ENG_DATA(f, data);
		return 0;
	} else if (o->cmd_type == FIO_URING_CMD_BSG) {
		struct bsg_data *data = NULL;
		unsigned int bs = 0;
		unsigned long long last_lba = 0;
		int ret;

		ret = fio_bsg_uring_cmd_read_capacity(td, &bs, &last_lba);
		if (ret) {
			return ret;
		}

		f->real_file_size = (last_lba + 1) * bs;
		fio_file_set_size_known(f);

		data = calloc(1, sizeof(struct bsg_data));
		data->bs = bs;

		FILE_SET_ENG_DATA(f, data);
		return 0;
	}
	return generic_get_file_size(td, f);
}

static int fio_ioring_get_zoned_model(struct thread_data *td,
				      struct fio_file *f,
				      enum zbd_zoned_model *model)
{
	return blkzoned_get_zoned_model(td, f, model);
}

static int fio_ioring_report_zones(struct thread_data *td,
				   struct fio_file *f, uint64_t offset,
				   struct zbd_zone *zbdz,
				   unsigned int nr_zones)
{
	return blkzoned_report_zones(td, f, offset, zbdz, nr_zones);
}

static int fio_ioring_reset_wp(struct thread_data *td, struct fio_file *f,
			       uint64_t offset, uint64_t length)
{
	return blkzoned_reset_wp(td, f, offset, length);
}

static int fio_ioring_get_max_open_zones(struct thread_data *td,
					 struct fio_file *f,
					 unsigned int *max_open_zones)
{
	return blkzoned_get_max_open_zones(td, f, max_open_zones);
}

static int fio_ioring_finish_zone(struct thread_data *td, struct fio_file *f,
				  uint64_t offset, uint64_t length)
{
	return blkzoned_finish_zone(td, f, offset, length);
}

static int fio_ioring_move_zone_wp(struct thread_data *td, struct fio_file *f,
				   struct zbd_zone *z, uint64_t length,
				   const char *buf)
{
	return blkzoned_move_zone_wp(td, f, z, length, buf);
}

static int fio_ioring_cmd_get_zoned_model(struct thread_data *td,
					  struct fio_file *f,
					  enum zbd_zoned_model *model)
{
	struct ioring_options *o = td->eo;

	if (o->cmd_type == FIO_URING_CMD_NVME)
		return fio_nvme_get_zoned_model(td, f, model);

	td_verror(td, EINVAL, "wrong cmd_type");
	log_err("%s: This cmd_type does not support get_zoned_model\n", f->file_name);
	return -EINVAL;
}

static int fio_ioring_cmd_report_zones(struct thread_data *td,
				       struct fio_file *f, uint64_t offset,
				       struct zbd_zone *zbdz,
				       unsigned int nr_zones)
{
	struct ioring_options *o = td->eo;

	if (o->cmd_type == FIO_URING_CMD_NVME)
		return fio_nvme_report_zones(td, f, offset, zbdz, nr_zones);

	td_verror(td, EINVAL, "wrong cmd_type");
	log_err("%s: This cmd_type does not support report_zones\n", f->file_name);
	return -EINVAL;
}

static int fio_ioring_cmd_reset_wp(struct thread_data *td, struct fio_file *f,
				   uint64_t offset, uint64_t length)
{
	struct ioring_options *o = td->eo;

	if (o->cmd_type == FIO_URING_CMD_NVME)
		return fio_nvme_reset_wp(td, f, offset, length);

	td_verror(td, EINVAL, "wrong cmd_type");
	log_err("%s: This cmd_type does not support reset_wp\n", f->file_name);
	return -EINVAL;
}

static int fio_ioring_cmd_finish_zone(struct thread_data *td, struct fio_file *f,
				      uint64_t offset, uint64_t length)
{
	return fio_nvme_finish_zone(td, f, offset, length);
}

static int fio_ioring_cmd_get_max_open_zones(struct thread_data *td,
					     struct fio_file *f,
					     unsigned int *max_open_zones)
{
	struct ioring_options *o = td->eo;

	if (o->cmd_type == FIO_URING_CMD_NVME)
		return fio_nvme_get_max_open_zones(td, f, max_open_zones);

	td_verror(td, EINVAL, "wrong cmd_type");
	log_err("%s: This cmd_type does not support get_max_open_zones\n", f->file_name);
	return -EINVAL;
}

static int fio_ioring_cmd_fetch_ruhs(struct thread_data *td, struct fio_file *f,
				     struct fio_ruhs_info *fruhs_info)
{
	struct ioring_options *o = td->eo;
	struct nvme_fdp_ruh_status *ruhs;
	int bytes, nr_ruhs, ret, i;

	if (o->cmd_type == FIO_URING_CMD_NVME) {
		nr_ruhs = fruhs_info->nr_ruhs;
		bytes = sizeof(*ruhs) + fruhs_info->nr_ruhs * sizeof(struct nvme_fdp_ruh_status_desc);

		ruhs = calloc(1, bytes);
		if (!ruhs)
			return -ENOMEM;

		ret = fio_nvme_iomgmt_ruhs(td, f, ruhs, bytes);
		if (ret)
			goto free;

		fruhs_info->nr_ruhs = le16_to_cpu(ruhs->nruhsd);
		for (i = 0; i < nr_ruhs; i++)
			fruhs_info->plis[i] = le16_to_cpu(ruhs->ruhss[i].pid);
	free:
		free(ruhs);
		return ret;
	}

	td_verror(td, EINVAL, "wrong cmd_type");
	log_err("%s: This cmd_type does not support fetch_ruhs\n", f->file_name);
	return -EINVAL;
}

static struct ioengine_ops ioengine_uring = {
	.name			= "io_uring",
	.version		= FIO_IOOPS_VERSION,
	.flags			= FIO_NO_OFFLOAD | FIO_ASYNCIO_SETS_ISSUE_TIME |
				  FIO_ATOMICWRITES | FIO_SKIPPABLE_IOMEM_ALLOC,
	.init			= fio_ioring_init,
	.post_init		= fio_ioring_post_init,
	.iomem_alloc		= fio_ioring_iomem_alloc,
	.iomem_free		= fio_ioring_iomem_free,
	.io_u_init		= fio_ioring_io_u_init,
	.io_u_free		= fio_ioring_io_u_free,
	.prep			= fio_ioring_prep,
	.queue			= fio_ioring_queue,
	.commit			= fio_ioring_commit,
	.getevents		= fio_ioring_getevents,
	.event			= fio_ioring_event,
	.cleanup		= fio_ioring_cleanup,
	.open_file		= fio_ioring_open_file,
	.close_file		= fio_ioring_close_file,
	.get_file_size		= generic_get_file_size,
	.get_zoned_model	= fio_ioring_get_zoned_model,
	.report_zones		= fio_ioring_report_zones,
	.reset_wp		= fio_ioring_reset_wp,
	.get_max_open_zones	= fio_ioring_get_max_open_zones,
	.finish_zone		= fio_ioring_finish_zone,
	.move_zone_wp		= fio_ioring_move_zone_wp,
	.options		= options,
	.option_struct_size	= sizeof(struct ioring_options),
};

static struct ioengine_ops ioengine_uring_cmd = {
	.name			= "io_uring_cmd",
	.version		= FIO_IOOPS_VERSION,
	.flags			= FIO_NO_OFFLOAD | FIO_MEMALIGN | FIO_RAWIO |
					FIO_ASYNCIO_SETS_ISSUE_TIME |
					FIO_MULTI_RANGE_TRIM |
					FIO_ASYNCIO_SYNC_SYNCFS,
	.init			= fio_ioring_init,
	.post_init		= fio_ioring_post_init,
	.io_u_init		= fio_ioring_io_u_init,
	.io_u_free		= fio_ioring_io_u_free,
	.prep			= fio_ioring_cmd_prep,
	.queue			= fio_ioring_queue,
	.commit			= fio_ioring_commit,
	.getevents		= fio_ioring_getevents,
	.event			= fio_ioring_cmd_event,
	.errdetails		= fio_ioring_cmd_errdetails,
	.cleanup		= fio_ioring_cleanup,
	.open_file		= fio_ioring_cmd_open_file,
	.close_file		= fio_ioring_cmd_close_file,
	.get_file_size		= fio_ioring_cmd_get_file_size,
	.get_zoned_model	= fio_ioring_cmd_get_zoned_model,
	.report_zones		= fio_ioring_cmd_report_zones,
	.reset_wp		= fio_ioring_cmd_reset_wp,
	.finish_zone		= fio_ioring_cmd_finish_zone,
	.get_max_open_zones	= fio_ioring_cmd_get_max_open_zones,
	.options		= options,
	.option_struct_size	= sizeof(struct ioring_options),
	.fdp_fetch_ruhs		= fio_ioring_cmd_fetch_ruhs,
};

static void fio_init fio_ioring_register(void)
{
	register_ioengine(&ioengine_uring);
	register_ioengine(&ioengine_uring_cmd);
}

static void fio_exit fio_ioring_unregister(void)
{
	unregister_ioengine(&ioengine_uring);
	unregister_ioengine(&ioengine_uring_cmd);
}
#endif
