// SPDX-License-Identifier: GPL-2.0
/*
 * fvhv: the Ferrovisor hypercall device (ADR-037).
 *
 * The hypervisor accepts hypercalls (VMCALL) only from CPL 0. User space (fvctl in the management
 * VM, the test init in workers) goes through /dev/fvhv (mode 0600): one ioctl per hypercall. At
 * most one argument is a guest-physical buffer; the driver copies the caller's data into kernel
 * memory, puts that memory's physical address into the argument, issues the VMCALL and copies the
 * result back.
 *
 * Buffers: kmalloc'ed memory of at most FVHV_SMALL bytes per call (images are uploaded in pieces by
 * IMG_WRITE, ADR-048; there is no staging window any more). Calls are serialized (one buffer).
 *
 * Built into the guest kernels by `cargo xtask guest-kernel` (copied to drivers/misc).
 */
#include <linux/fs.h>
#include <linux/io.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#define FVHV_MAGIC 0x46560000ULL
#define FVHV_MAX_NR 0x100
#define FVHV_SMALL (64 * 1024)

/* flags */
#define FVHV_IN 1  /* copy the user buffer to the hypervisor's view before the call */
#define FVHV_OUT 2 /* copy it back afterwards */

/* Shared with fv-hypercall (`dev` module); 72 bytes. */
struct fvhv_call {
	__u64 nr;
	__u64 a[4];
	__u64 buf;     /* user pointer, 0 = no buffer */
	__u64 buf_len;
	__u32 buf_arg; /* index into a[] that receives the buffer's guest-physical address */
	__u32 flags;
	__s64 ret;     /* the hypercall's RAX */
};

#define FVHV_IOC_CALL _IOWR('F', 1, struct fvhv_call)

static DEFINE_MUTEX(fvhv_lock);

static u64 fvhv_vmcall(u64 rax, u64 b, u64 c, u64 d, u64 s)
{
	asm volatile("vmcall" : "+a"(rax) : "b"(b), "c"(c), "d"(d), "S"(s) : "memory");
	return rax;
}

static long fvhv_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	struct fvhv_call c;
	void *buf = NULL;
	bool small = false;
	long err = 0;

	if (cmd != FVHV_IOC_CALL)
		return -ENOTTY;
	if (copy_from_user(&c, (void __user *)arg, sizeof(c)))
		return -EFAULT;
	if (c.nr >= FVHV_MAX_NR)
		return -EINVAL;
	if (c.buf && c.buf_arg > 3)
		return -EINVAL;

	mutex_lock(&fvhv_lock);
	if (c.buf) {
		if (c.buf_len <= FVHV_SMALL) {
			buf = kzalloc(c.buf_len ? c.buf_len : 1, GFP_KERNEL);
			if (!buf) {
				err = -ENOMEM;
				goto out;
			}
			small = true;
			c.a[c.buf_arg] = virt_to_phys(buf);
		} else {
			err = -E2BIG;
			goto out;
		}
		if (c.flags & FVHV_IN) {
			if (copy_from_user(buf, (void __user *)c.buf, c.buf_len)) {
				err = -EFAULT;
				goto out;
			}
		} else {
			memset(buf, 0, c.buf_len);
		}
	}
	c.ret = (s64)fvhv_vmcall(FVHV_MAGIC | c.nr, c.a[0], c.a[1], c.a[2], c.a[3]);
	if (c.buf && (c.flags & FVHV_OUT) &&
	    copy_to_user((void __user *)c.buf, buf, c.buf_len)) {
		err = -EFAULT;
		goto out;
	}
	if (copy_to_user((void __user *)arg, &c, sizeof(c)))
		err = -EFAULT;
out:
	if (small)
		kfree(buf);
	mutex_unlock(&fvhv_lock);
	return err;
}

static const struct file_operations fvhv_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = fvhv_ioctl,
};

static struct miscdevice fvhv_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "fvhv",
	.fops = &fvhv_fops,
	.mode = 0600,
};

static int __init fvhv_init(void)
{
	pr_info("fvhv: hypercall device, buffers up to %d KiB\n", FVHV_SMALL / 1024);
	return misc_register(&fvhv_dev);
}
device_initcall(fvhv_init);

MODULE_DESCRIPTION("Ferrovisor hypercall device");
MODULE_LICENSE("GPL");
