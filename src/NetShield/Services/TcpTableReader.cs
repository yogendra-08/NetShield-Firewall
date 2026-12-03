using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using NetShield.Models;

namespace NetShield.Services;

/// <summary>Reads the kernel TCP connection table (with owning process IDs) via iphlpapi.dll.</summary>
internal static class TcpTableReader
{
    private const int AfInet = 2, AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;
    private const uint NoError = 0, InsufficientBuffer = 122;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int addressFamily, int tableClass, uint reserved);

    public static IReadOnlyList<ConnectionInfo> ReadAll()
    {
        var list = new List<ConnectionInfo>(ReadTable(AfInet));
        try { list.AddRange(ReadTable(AfInet6)); }
        catch (Win32Exception) { /* IPv6 stack not installed or disabled */ }
        return list;
    }

    private static List<ConnectionInfo> ReadTable(int family)
    {
        var size = 0;
        var result = GetExtendedTcpTable(IntPtr.Zero, ref size, true, family, TcpTableOwnerPidAll, 0);

        for (var attempt = 0; attempt < 5; attempt++)
        {
            if (result != InsufficientBuffer && result != NoError)
                throw new Win32Exception((int)result);

            size = Math.Max(size, 4) + 4096;   // the table can grow between the two calls
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                result = GetExtendedTcpTable(buffer, ref size, true, family, TcpTableOwnerPidAll, 0);
                if (result == NoError) return Parse(buffer, family);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        throw new Win32Exception((int)result);
    }

    private static List<ConnectionInfo> Parse(IntPtr buffer, int family)
    {
        var count = Marshal.ReadInt32(buffer);
        var rows = new List<ConnectionInfo>(count);
        var v4 = family == AfInet;
        var rowSize = v4 ? 24 : 56;

        for (var i = 0; i < count; i++)
        {
            var row = IntPtr.Add(buffer, 4 + i * rowSize);
            if (v4)
            {
                // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid
                rows.Add(new ConnectionInfo(
                    ReadAddress(row, 4, 4),
                    DecodePort(Marshal.ReadInt32(row, 8)),
                    ReadAddress(row, 12, 4),
                    DecodePort(Marshal.ReadInt32(row, 16)),
                    (TcpConnectionState)Marshal.ReadInt32(row, 0),
                    Marshal.ReadInt32(row, 20)));
            }
            else
            {
                // MIB_TCP6ROW_OWNER_PID: localAddr[16], localScope, localPort, remoteAddr[16], remoteScope, remotePort, state, pid
                rows.Add(new ConnectionInfo(
                    ReadAddress(row, 0, 16, Marshal.ReadInt32(row, 16)),
                    DecodePort(Marshal.ReadInt32(row, 20)),
                    ReadAddress(row, 24, 16, Marshal.ReadInt32(row, 40)),
                    DecodePort(Marshal.ReadInt32(row, 44)),
                    (TcpConnectionState)Marshal.ReadInt32(row, 48),
                    Marshal.ReadInt32(row, 52)));
            }
        }
        return rows;
    }

    private static IPAddress ReadAddress(IntPtr row, int offset, int length, long scope = 0)
    {
        var bytes = new byte[length];
        Marshal.Copy(IntPtr.Add(row, offset), bytes, 0, length);
        return length == 16 ? new IPAddress(bytes, scope) : new IPAddress(bytes);
    }

    // Ports are stored in network byte order in the low 16 bits.
    private static int DecodePort(int raw) => ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);
}
