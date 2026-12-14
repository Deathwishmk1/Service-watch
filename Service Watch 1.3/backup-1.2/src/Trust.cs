// Service Watch - checks a program file's digital signature with Windows' own WinVerifyTrust,
// both signatures embedded in the file and the catalog signatures most Windows files use.
// Revocation is not checked online, so a check never touches the network.
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace ServiceWatch
{
    internal static class Trust
    {
        static readonly Guid GenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        const int NoCatalog = int.MinValue;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WINTRUST_FILE_INFO
        {
            public int cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WINTRUST_CATALOG_INFO
        {
            public int cbStruct;
            public int dwCatalogVersion;
            public string pcwszCatalogFilePath;
            public string pcwszMemberTag;
            public string pcwszMemberFilePath;
            public IntPtr hMemberFile;
            public IntPtr pbCalculatedFileHash;
            public int cbCalculatedFileHash;
            public IntPtr pcCatalogContext;
            public IntPtr hCatAdmin;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct WINTRUST_DATA
        {
            public int cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public int dwUIChoice;
            public int fdwRevocationChecks;
            public int dwUnionChoice;
            public IntPtr pInfo;
            public int dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public int dwProvFlags;
            public int dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct CATALOG_INFO
        {
            public int cbStruct;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string wszCatalogFile;
        }

        [DllImport("wintrust.dll")]
        static extern int WinVerifyTrust(IntPtr hwnd, [In] ref Guid action, ref WINTRUST_DATA data);

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
        static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string hashAlgorithm, IntPtr strongHashPolicy, int flags);

        [DllImport("wintrust.dll")]
        static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, IntPtr file, ref int hashSize, [Out] byte[] hash, int flags);

        [DllImport("wintrust.dll")]
        static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, int hashSize, int flags, IntPtr previous);

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
        static extern bool CryptCATCatalogInfoFromContext(IntPtr catInfo, ref CATALOG_INFO info, int flags);

        [DllImport("wintrust.dll")]
        static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr catInfo, int flags);

        [DllImport("wintrust.dll")]
        static extern bool CryptCATAdminReleaseContext(IntPtr admin, int flags);

        [DllImport("wintrust.dll")]
        static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);

        [DllImport("wintrust.dll")]
        static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provData, int signerIndex, bool counterSigner, int counterSignerIndex);

        [DllImport("crypt32.dll", CharSet = CharSet.Unicode)]
        static extern int CertGetNameString(IntPtr cert, int type, int flags, IntPtr typePara, StringBuilder name, int size);

        /// <summary>
        /// "Valid", "NotSigned", "HashMismatch", "NotTrusted", "Expired", "Revoked" or "Unknown";
        /// signer is the certificate's name (e.g. "Microsoft Windows") when there is one.
        /// </summary>
        public static string Check(string path, out string signer)
        {
            signer = null;
            int embedded = VerifyFile(path, out signer);
            uint code = (uint)embedded;
            bool noEmbedded = code == 0x800B0100 || code == 0x800B0003 || code == 0x80092003;
            if (!noEmbedded) return Status(embedded);
            foreach (string algorithm in new[] { "SHA256", "SHA1" })
            {
                int catalog = VerifyCatalog(path, algorithm, out signer);
                if (catalog != NoCatalog) return Status(catalog);
            }
            signer = null;
            return "NotSigned";
        }

        static string Status(int result)
        {
            switch ((uint)result)
            {
                case 0: return "Valid";
                case 0x800B0100: case 0x800B0003: return "NotSigned";
                case 0x80096010: return "HashMismatch";
                case 0x800B0109: case 0x800B010A: case 0x800B0111: case 0x800B0004: return "NotTrusted";
                case 0x800B0101: return "Expired";
                case 0x800B010C: return "Revoked";
                default: return "Unknown";
            }
        }

        static int VerifyFile(string path, out string signer)
        {
            var info = new WINTRUST_FILE_INFO();
            info.cbStruct = Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
            info.pcwszFilePath = path;
            IntPtr p = Marshal.AllocHGlobal(info.cbStruct);
            try
            {
                Marshal.StructureToPtr(info, p, false);
                return Verify(1 /* WTD_CHOICE_FILE */, p, out signer);
            }
            finally
            {
                Marshal.DestroyStructure(p, typeof(WINTRUST_FILE_INFO));
                Marshal.FreeHGlobal(p);
            }
        }

        static int VerifyCatalog(string path, string algorithm, out string signer)
        {
            signer = null;
            IntPtr admin;
            if (!CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, algorithm, IntPtr.Zero, 0)) return NoCatalog;
            try
            {
                using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    IntPtr handle = file.SafeFileHandle.DangerousGetHandle();
                    int size = 0;
                    CryptCATAdminCalcHashFromFileHandle2(admin, handle, ref size, null, 0);
                    if (size <= 0 || size > 128) return NoCatalog;
                    var hash = new byte[size];
                    if (!CryptCATAdminCalcHashFromFileHandle2(admin, handle, ref size, hash, 0)) return NoCatalog;
                    IntPtr catInfo = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, IntPtr.Zero);
                    if (catInfo == IntPtr.Zero) return NoCatalog;
                    IntPtr hashCopy = Marshal.AllocHGlobal(size);
                    try
                    {
                        var ci = new CATALOG_INFO();
                        ci.cbStruct = Marshal.SizeOf(typeof(CATALOG_INFO));
                        if (!CryptCATCatalogInfoFromContext(catInfo, ref ci, 0)) return NoCatalog;
                        Marshal.Copy(hash, 0, hashCopy, size);
                        var info = new WINTRUST_CATALOG_INFO();
                        info.cbStruct = Marshal.SizeOf(typeof(WINTRUST_CATALOG_INFO));
                        info.pcwszCatalogFilePath = ci.wszCatalogFile;
                        info.pcwszMemberTag = BitConverter.ToString(hash).Replace("-", "");
                        info.pcwszMemberFilePath = path;
                        info.hMemberFile = handle;
                        info.pbCalculatedFileHash = hashCopy;
                        info.cbCalculatedFileHash = size;
                        info.hCatAdmin = admin;
                        IntPtr p = Marshal.AllocHGlobal(info.cbStruct);
                        try
                        {
                            Marshal.StructureToPtr(info, p, false);
                            return Verify(2 /* WTD_CHOICE_CATALOG */, p, out signer);
                        }
                        finally
                        {
                            Marshal.DestroyStructure(p, typeof(WINTRUST_CATALOG_INFO));
                            Marshal.FreeHGlobal(p);
                        }
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(hashCopy);
                        CryptCATAdminReleaseCatalogContext(admin, catInfo, 0);
                    }
                }
            }
            catch (IOException) { return NoCatalog; }
            catch (UnauthorizedAccessException) { return NoCatalog; }
            finally
            {
                CryptCATAdminReleaseContext(admin, 0);
            }
        }

        static int Verify(int choice, IntPtr info, out string signer)
        {
            signer = null;
            var data = new WINTRUST_DATA();
            data.cbStruct = Marshal.SizeOf(typeof(WINTRUST_DATA));
            data.dwUIChoice = 2;            // WTD_UI_NONE
            data.fdwRevocationChecks = 0;   // WTD_REVOKE_NONE
            data.dwUnionChoice = choice;
            data.pInfo = info;
            data.dwStateAction = 1;         // WTD_STATEACTION_VERIFY
            data.dwProvFlags = 0x1000 | 0x10; // cache-only URL retrieval, no revocation check: never online
            Guid action = GenericVerifyV2;
            IntPtr noWindow = new IntPtr(-1);
            int result = WinVerifyTrust(noWindow, ref action, ref data);
            try
            {
                if (data.hWVTStateData != IntPtr.Zero) signer = SignerName(data.hWVTStateData);
            }
            finally
            {
                data.dwStateAction = 2;     // WTD_STATEACTION_CLOSE
                WinVerifyTrust(noWindow, ref action, ref data);
            }
            return result;
        }

        static string SignerName(IntPtr state)
        {
            IntPtr provider = WTHelperProvDataFromStateData(state);
            if (provider == IntPtr.Zero) return null;
            IntPtr signerInfo = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
            if (signerInfo == IntPtr.Zero) return null;
            // CRYPT_PROVIDER_SGNR: cbStruct (4), sftVerifyAsOf (8), csCertChain (4), pasCertChain (pointer)
            int chainLength = Marshal.ReadInt32(signerInfo, 12);
            IntPtr chain = Marshal.ReadIntPtr(signerInfo, 16);
            if (chainLength < 1 || chain == IntPtr.Zero) return null;
            // CRYPT_PROVIDER_CERT: cbStruct (4, padded to a pointer), pCert
            IntPtr cert = Marshal.ReadIntPtr(chain, IntPtr.Size);
            if (cert == IntPtr.Zero) return null;
            var name = new StringBuilder(256);
            int n = CertGetNameString(cert, 4 /* CERT_NAME_SIMPLE_DISPLAY_TYPE */, 0, IntPtr.Zero, name, name.Capacity);
            return n > 1 ? name.ToString() : null;
        }
    }
}
