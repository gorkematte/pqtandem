"""Build a complete RFC 8554 SHA256/M32/W8 LMS tree with the Windows CUDA toolkit."""

import argparse
import ctypes as ct
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import struct
import sys


HASH_BYTES = 32
CHAINS_PER_LEAF = 34
ENDPOINT_BYTES = CHAINS_PER_LEAF * HASH_BYTES
THREADS_PER_BLOCK = 128
BATCH_LEAVES = 4096
D_PBLC, D_LEAF, D_INTR = 0x8080, 0x8282, 0x8383


def checked(function, *args):
    code = function(*args)
    if code != 0:
        raise RuntimeError(f"{function.__name__} returned {code}")


def compile_kernel(nvrtc, architecture):
    """Compile PTX in memory for the selected GPU."""
    source = Path(__file__).with_name("chains.cu").read_bytes()
    program = ct.c_void_p()
    checked(nvrtc.nvrtcCreateProgram, ct.byref(program), source, b"chains.cu", 0, None, None)
    try:
        options = (ct.c_char_p * 1)(f"--gpu-architecture=compute_{architecture}".encode("ascii"))
        if nvrtc.nvrtcCompileProgram(program, len(options), options):
            size = ct.c_size_t()
            checked(nvrtc.nvrtcGetProgramLogSize, program, ct.byref(size))
            log = ct.create_string_buffer(size.value)
            checked(nvrtc.nvrtcGetProgramLog, program, log)
            raise RuntimeError(log.value.decode(errors="replace"))
        size = ct.c_size_t()
        checked(nvrtc.nvrtcGetPTXSize, program, ct.byref(size))
        ptx = ct.create_string_buffer(size.value)
        checked(nvrtc.nvrtcGetPTX, program, ptx)
        return ptx
    finally:
        checked(nvrtc.nvrtcDestroyProgram, ct.byref(program))


@contextmanager
def cuda_kernel():
    if os.name != "nt" or not os.environ.get("CUDA_PATH"):
        raise RuntimeError("This optional helper requires Windows and CUDA_PATH set to the CUDA toolkit directory.")
    binaries = Path(os.environ["CUDA_PATH"]) / "bin"
    compilers = sorted(binaries.glob("nvrtc64_*.dll"))
    if len(compilers) != 1:
        raise RuntimeError("Expected a single nvrtc64_*.dll under CUDA_PATH/bin.")
    with os.add_dll_directory(str(binaries)):
        nvrtc = ct.WinDLL(str(compilers[0]))
        driver = ct.WinDLL("nvcuda.dll")
        checked(driver.cuInit, 0)
        device = ct.c_int()
        checked(driver.cuDeviceGet, ct.byref(device), 0)
        major, minor = ct.c_int(), ct.c_int()
        # CUDA driver attribute IDs for the major and minor compute capability.
        checked(driver.cuDeviceGetAttribute, ct.byref(major), 75, device)
        checked(driver.cuDeviceGetAttribute, ct.byref(minor), 76, device)
        count = ct.c_int()
        checked(nvrtc.nvrtcGetNumSupportedArchs, ct.byref(count))
        architectures = (ct.c_int * count.value)()
        checked(nvrtc.nvrtcGetSupportedArchs, architectures)
        supported = [arch for arch in architectures if arch <= major.value * 10 + minor.value]
        if not supported:
            raise RuntimeError("The installed toolkit cannot target this GPU.")
        ptx = compile_kernel(nvrtc, max(supported))
        context = ct.c_void_p()
        checked(driver.cuCtxCreate_v2, ct.byref(context), 0, device)
        try:
            module = ct.c_void_p()
            checked(driver.cuModuleLoadData, ct.byref(module), ptx)
            try:
                kernel = ct.c_void_p()
                checked(driver.cuModuleGetFunction, ct.byref(kernel), module, b"end_points")
                yield driver, kernel
            finally:
                checked(driver.cuModuleUnload, module)
        finally:
            checked(driver.cuCtxDestroy_v2, context)


@contextmanager
def device_buffer(driver, length, erase=False):
    pointer = ct.c_uint64()
    checked(driver.cuMemAlloc_v2, ct.byref(pointer), ct.c_size_t(length))
    try:
        yield pointer
    finally:
        try:
            if erase:
                checked(driver.cuMemsetD8_v2, pointer, 0, ct.c_size_t(length))
        finally:
            checked(driver.cuMemFree_v2, pointer)


def fill_leaves(driver, kernel, secret, tree, leaf_count):
    """Compute all 34 LM-OTS chain endpoints per leaf, then hash them into the tree."""
    identifier = secret[:16]
    prefix = (ct.c_uint32 * 12)(*struct.unpack(">12I", secret))
    capacity = min(BATCH_LEAVES, leaf_count)
    host_output = (ct.c_ubyte * (capacity * ENDPOINT_BYTES))()
    offset, count = ct.c_uint32(), ct.c_uint32()
    with device_buffer(driver, 48, erase=True) as seed_buffer, \
            device_buffer(driver, len(host_output)) as output:
        checked(driver.cuMemcpyHtoD_v2, seed_buffer, prefix, ct.c_size_t(48))
        arguments = (ct.c_void_p * 4)(*[ct.addressof(v) for v in (seed_buffer, offset, count, output)])
        for start in range(0, leaf_count, capacity):
            offset.value = start
            count.value = min(capacity, leaf_count - start)
            threads = CHAINS_PER_LEAF * count.value
            blocks = (threads + THREADS_PER_BLOCK - 1) // THREADS_PER_BLOCK
            checked(driver.cuLaunchKernel, kernel, blocks, 1, 1, THREADS_PER_BLOCK, 1, 1,
                    0, None, arguments, None)
            checked(driver.cuMemcpyDtoH_v2, host_output, output,
                    ct.c_size_t(count.value * ENDPOINT_BYTES))
            batch = memoryview(host_output).cast("B")
            for i in range(count.value):
                q = start + i
                node = leaf_count + q
                ots = hashlib.sha256(identifier + struct.pack(">IH", q, D_PBLC))
                ots.update(batch[i * ENDPOINT_BYTES:(i + 1) * ENDPOINT_BYTES])
                tree[node * 32:(node + 1) * 32] = hashlib.sha256(
                    identifier + struct.pack(">IH", node, D_LEAF) + ots.digest()).digest()
    ct.memset(prefix, 0, ct.sizeof(prefix))


def full_tree(height, secret):
    leaf_count = 1 << height
    nodes = bytearray(2 * leaf_count * HASH_BYTES)
    with cuda_kernel() as (driver, kernel):
        fill_leaves(driver, kernel, secret, nodes, leaf_count)
    identifier = secret[:16]
    for node in range(leaf_count - 1, 0, -1):
        children = nodes[node * 64:(node + 1) * 64]
        nodes[node * 32:(node + 1) * 32] = hashlib.sha256(
            identifier + struct.pack(">IH", node, D_INTR) + children).digest()
    return nodes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("height", type=int, choices=(5, 10, 15, 20))
    parser.add_argument("key", type=Path, help="temporary file with a 16-byte tree ID and 32-byte test seed")
    parser.add_argument("output", type=Path, help="new file for public tree nodes")
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError("The output file already exists.")
    with args.key.open("rb") as f:
        secret = f.read(49)
    if len(secret) != 48:
        raise ValueError("Expected a 16-byte tree identifier followed by a 32-byte seed.")
    nodes = full_tree(args.height, secret)
    with args.output.open("xb") as f:
        f.write(nodes)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"LMS tree precomputation failed: {exc}", file=sys.stderr)
        sys.exit(2)
