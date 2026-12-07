param(
    [string]$ExePath = "D:\PROYECTOS IA\FIREWALLx\FIREWALLx.exe",
    [string]$IcoPath = "D:\PROYECTOS IA\FIREWALLx\assets\firewallx.ico"
)

$src = @'
using System;
using System.IO;
using System.Runtime.InteropServices;

public class IconInjector {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr BeginUpdateResource(string pFileName, bool bDeleteExistingResources);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool UpdateResource(IntPtr hUpdate, IntPtr lpType, IntPtr lpName, ushort wLanguage, byte[] lpData, uint cbData);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool EndUpdateResource(IntPtr hUpdate, bool fDiscard);

    public static bool InjectIcon(string exePath, string icoPath) {
        if (!File.Exists(exePath) || !File.Exists(icoPath)) return false;
        byte[] icoBytes = File.ReadAllBytes(icoPath);
        if (icoBytes.Length < 6) return false;

        ushort type = BitConverter.ToUInt16(icoBytes, 2);
        ushort count = BitConverter.ToUInt16(icoBytes, 4);
        if (type != 1 || count == 0) return false;

        IntPtr hUpdate = BeginUpdateResource(exePath, false);
        if (hUpdate == IntPtr.Zero) return false;

        // Group Icon Header: 6 bytes + 14 * count
        byte[] grpBytes = new byte[6 + 14 * count];
        Buffer.BlockCopy(icoBytes, 0, grpBytes, 0, 6);

        IntPtr RT_ICON = (IntPtr)3;
        IntPtr RT_GROUP_ICON = (IntPtr)14;

        for (int i = 0; i < count; i++) {
            int dirOffset = 6 + i * 16;
            int grpOffset = 6 + i * 14;

            Buffer.BlockCopy(icoBytes, dirOffset, grpBytes, grpOffset, 12);
            ushort iconId = (ushort)(i + 1);
            byte[] idBytes = BitConverter.GetBytes(iconId);
            grpBytes[grpOffset + 12] = idBytes[0];
            grpBytes[grpOffset + 13] = idBytes[1];

            uint bytesInRes = BitConverter.ToUInt32(icoBytes, dirOffset + 8);
            uint imageOffset = BitConverter.ToUInt32(icoBytes, dirOffset + 12);

            byte[] iconData = new byte[bytesInRes];
            Buffer.BlockCopy(icoBytes, (int)imageOffset, iconData, 0, (int)bytesInRes);

            if (!UpdateResource(hUpdate, RT_ICON, (IntPtr)iconId, 0, iconData, (uint)iconData.Length)) {
                EndUpdateResource(hUpdate, true);
                return false;
            }
        }

        if (!UpdateResource(hUpdate, RT_GROUP_ICON, (IntPtr)1, 0, grpBytes, (uint)grpBytes.Length)) {
            EndUpdateResource(hUpdate, true);
            return false;
        }

        return EndUpdateResource(hUpdate, false);
    }
}
'@

Add-Type -TypeDefinition $src
$res1 = [IconInjector]::InjectIcon($ExePath, $IcoPath)
Write-Output "Icon injected into $ExePath : $res1"
