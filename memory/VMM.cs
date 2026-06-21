using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

// same code I use for all my externals 

namespace FoulzExternal
{
    namespace buffer
    {
        [StructLayout(LayoutKind.Sequential)]
        public struct Buffer
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4096)]
            public byte[] data;
        }
    }
    public class Memory
    {
        [DllImport("kernel32.dll")]
        private static extern IntPtr OpenProcess(uint a, bool b, int p);

        [DllImport("kernel32.dll")]
        private static extern IntPtr VirtualAlloc(IntPtr a, UIntPtr s, uint t, uint p);

        [DllImport("kernel32.dll")]
        private static extern bool VirtualFree(IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);

        [DllImport("kernel32.dll", CharSet = CharSet.Auto)]
        private static extern IntPtr GetModuleHandle(string n);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true)]
        private static extern IntPtr GetProcAddress(IntPtr m, string n);

        private delegate int SFn(IntPtr h, IntPtr a, byte[] b, uint l, out uint r);

        private SFn _r;
        private SFn _w;

        private IntPtr _readShellcode;
        private IntPtr _writeShellcode;

        public IntPtr Handle;
        public long Base;

        private static IntPtr _cachedReadShellcode;
        private static IntPtr _cachedWriteShellcode;
        private static bool _shellcodesInitialized;

        public bool Attach(string n)
        {
            Process[] ps = Process.GetProcessesByName(n);
            if (ps.Length == 0) return false;

            Process p = ps[0];
            Handle = OpenProcess(0x1F0FFF, false, p.Id);
            Base = p.MainModule.BaseAddress.ToInt64();

            if (!_shellcodesInitialized)
            {
                _readShellcode = v("NtReadVirtualMemory");
                _writeShellcode = v("NtWriteVirtualMemory");
                _cachedReadShellcode = _readShellcode;
                _cachedWriteShellcode = _writeShellcode;
                _shellcodesInitialized = true;
            }
            else
            {
                _readShellcode = _cachedReadShellcode;
                _writeShellcode = _cachedWriteShellcode;
            }

            _r = (SFn)Marshal.GetDelegateForFunctionPointer(_readShellcode, typeof(SFn));
            _w = (SFn)Marshal.GetDelegateForFunctionPointer(_writeShellcode, typeof(SFn));

            return Handle != IntPtr.Zero;
        }

        public void Detach()
        {
            if (_shellcodesInitialized)
            {
                if (_readShellcode != IntPtr.Zero)
                {
                    VirtualFree(_readShellcode, UIntPtr.Zero, 0x8000);
                    _readShellcode = IntPtr.Zero;
                }
                if (_writeShellcode != IntPtr.Zero)
                {
                    VirtualFree(_writeShellcode, UIntPtr.Zero, 0x8000);
                    _writeShellcode = IntPtr.Zero;
                }
                _shellcodesInitialized = false;
            }
            _r = null;
            _w = null;
            if (Handle != IntPtr.Zero)
            {
                CloseHandle(Handle);
                Handle = IntPtr.Zero;
            }
        }

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr hObject);

        private IntPtr v(string n)
        {
            IntPtr m = GetModuleHandle("ntdll.dll");
            IntPtr a = GetProcAddress(m, n);
            uint id = 0;

            for (int i = 0; i < 32; i++)
            {
                if (Marshal.ReadByte(a, i) == 0xB8)
                {
                    id = (uint)Marshal.ReadInt32(a, i + 1);
                    break;
                }
            }

            byte[] c = {
                0x4C, 0x8B, 0xD1,
                0xB8, 0x00, 0x00, 0x00, 0x00,
                0x0F, 0x05,
                0xC3
            };

            byte[] b = BitConverter.GetBytes(id);
            Buffer.BlockCopy(b, 0, c, 4, 4);

            IntPtr s = VirtualAlloc(IntPtr.Zero, (UIntPtr)c.Length, 0x3000, 0x40);
            Marshal.Copy(c, 0, s, c.Length);
            return s;
        }

        public T Read<T>(long a) where T : struct
        {
            if (a <= 0 || a > 0x7FFFFFFFFFFF) return default;
            if (_r == null) return default;

            try
            {
                int s = Marshal.SizeOf(typeof(T));
                byte[] b = new byte[s];
                uint bytesRead = 0;
                int result = _r(Handle, (IntPtr)a, b, (uint)s, out bytesRead);
                if (result != 0 || bytesRead != s) return default;
                GCHandle h = GCHandle.Alloc(b, GCHandleType.Pinned);
                T d = (T)Marshal.PtrToStructure(h.AddrOfPinnedObject(), typeof(T));
                h.Free();
                return d;
            }
            catch
            {
                return default;
            }
        }

        public void Write<T>(long a, T v) where T : struct
        {
            if (a <= 0 || a > 0x7FFFFFFFFFFF) return;
            if (_w == null) return;

            try
            {
                int s = Marshal.SizeOf(typeof(T));
                byte[] b = new byte[s];
                IntPtr p = Marshal.AllocHGlobal(s);
                Marshal.StructureToPtr(v, p, false);
                Marshal.Copy(p, b, 0, s);
                Marshal.FreeHGlobal(p);
                uint bytesWritten = 0;
                _w(Handle, (IntPtr)a, b, (uint)s, out bytesWritten);
            }
            catch { }
        }

        public long ReadPtr(long a) => Read<long>(a);

        public string ReadString(long address)
        {
            var buffer = Read<buffer.Buffer>(address);
            return Encoding.UTF8.GetString(buffer.data).Split('\0')[0];
        }
    }
}