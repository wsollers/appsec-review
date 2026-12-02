using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Win32.SafeHandles;

// Compiled into the private image, never from a target or at worker startup.
public static class ProjectInput
{
    static readonly XNamespace Ms = "http://schemas.microsoft.com/developer/msbuild/2003";
    const string Axis = "'$(Configuration)|$(Platform)'=='Release|x64'";
    const string Targets = @"$(VCTargetsPath)\Microsoft.Cpp.";
    static readonly HashSet<string> SourceExtensions = new HashSet<string>(
        new[] { ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".tpp" },
        StringComparer.OrdinalIgnoreCase);

    static void Check(bool ok)
    {
        if (!ok) throw new InvalidDataException("Unsupported or ambiguous worker input.");
    }

    [StructLayout(LayoutKind.Sequential)]
    struct FileInfoByHandle
    {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
        public uint Volume, LengthHigh, LengthLow, Links, IndexHigh, IndexLow;
    }
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, out FileInfoByHandle info);

    public static void PlainPath(string path)
    {
        for (string p = Path.GetFullPath(path); p != null; p = Path.GetDirectoryName(p))
            Check((File.GetAttributes(p) & FileAttributes.ReparsePoint) == 0);
    }

    public static FileStream OpenFile(string path, long limit)
    {
        PlainPath(path);
        var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try {
            FileInfoByHandle info;
            Check(GetFileInformationByHandle(stream.SafeFileHandle, out info) && info.Links == 1);
            Check(stream.Length > 0 && stream.Length <= limit);
            return stream;
        } catch { stream.Dispose(); throw; }
    }

    public static void CheckProduct(FileStream f, string name)
    {
        var r = new BinaryReader(f);
        if (name == "product.exe") {
            Check(f.Length >= 64 && r.ReadUInt16() == 0x5a4d);
            f.Position = 0x3c;
            int pe = r.ReadInt32();
            Check(pe >= 64 && pe <= f.Length - 26);
            f.Position = pe;
            Check(r.ReadUInt32() == 0x4550 && r.ReadUInt16() == 0x8664);
            f.Position = (long)pe + 22;
            Check((r.ReadUInt16() & 0x2002) == 2 && r.ReadUInt16() == 0x20b);
        } else if (name == "product.pdb") {
            var sig = System.Text.Encoding.ASCII.GetBytes("Microsoft C/C++ MSF 7.00\r\n\u001aDS\0\0\0");
            Check(r.ReadBytes(sig.Length).SequenceEqual(sig));
        } else Check(name == "msbuild.binlog");
        f.Position = 0;
    }

    static void Component(string s)
    {
        Check(Regex.IsMatch(s, @"\A[A-Za-z0-9_][A-Za-z0-9_+(). -]{0,119}\z") &&
              !s.EndsWith(".") && !s.EndsWith(" ") && !s.StartsWith(" ") &&
              !Regex.IsMatch(s, @"\A(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]) *(\.|$)",
                             RegexOptions.IgnoreCase | RegexOptions.CultureInvariant));
    }

    static string Relative(string s, bool posix)
    {
        Check(!posix || !s.Contains('\\'));
        var parts = s.Replace('/', '\\').Split('\\');
        foreach (var part in parts) Component(part);
        return String.Join("\\", parts);
    }

    static void Attrs(XElement e, params string[] allowed)
    {
        Check(e.Attributes().All(a =>
            (a.IsNamespaceDeclaration && e.Parent == null && a.Name == "xmlns" && a.Value == Ms.NamespaceName) ||
            (a.Name.Namespace == XNamespace.None && allowed.Contains(a.Name.LocalName))));
    }

    static void Fields(XElement e, IDictionary<string, string[]> allowed)
    {
        var seen = new HashSet<string>();
        foreach (var child in e.Elements()) {
            string[] options;
            Attrs(child);
            Check(!child.HasElements && seen.Add(child.Name.LocalName) &&
                  allowed.TryGetValue(child.Name.LocalName, out options) &&
                  options.Contains(child.Value));
        }
    }

    static void Validate(XElement root, string sdk, List<string> units)
    {
        Check(root != null && root.Name == Ms + "Project");
        foreach (var node in root.DescendantNodesAndSelf()) {
            var el = node as XElement;
            if (el != null) {
                Check(el.Name.Namespace == Ms);
                if (el.HasElements) Check(!el.Nodes().OfType<XText>().Any(t => !String.IsNullOrWhiteSpace(t.Value)));
            } else Check(node is XText || node is XComment);
        }
        Attrs(root, "DefaultTargets", "ToolsVersion");
        Check((string)root.Attribute("DefaultTargets") == "Build" &&
              new[] { null, "Current", "15.0", "4.0" }.Contains((string)root.Attribute("ToolsVersion")));
        int section = 0;
        bool axis = false, application = false;
        foreach (var e in root.Elements()) {
            string label = (string)e.Attribute("Label");
            string kind = e.Name.LocalName;
            if (kind == "Import") {
                Attrs(e, "Project");
                var imports = new[] { "Default.props", "props", "targets" };
                Check(section < imports.Length && !e.HasElements && String.IsNullOrWhiteSpace(e.Value) &&
                      (string)e.Attribute("Project") == Targets + imports[section++]);
            } else if (section == 0 && kind == "ItemGroup" && label == "ProjectConfigurations") {
                Attrs(e, "Label");
                var pc = e.Elements().Single();
                Attrs(pc, "Include");
                Check(!axis && pc.Name == Ms + "ProjectConfiguration" && (string)pc.Attribute("Include") == "Release|x64");
                Fields(pc, new Dictionary<string, string[]> {
                    { "Configuration", new[] { "Release" } }, { "Platform", new[] { "x64" } } });
                Check(pc.Elements().Count() == 2);
                axis = true;
            } else if (section == 0 && kind == "PropertyGroup" && label == "Globals") {
                Attrs(e, "Label");
                foreach (var field in e.Elements()) {
                    Attrs(field);
                    Guid guid;
                    Check(!field.HasElements &&
                          ((field.Name == Ms + "ProjectGuid" && Guid.TryParseExact(field.Value, "B", out guid)) ||
                           (field.Name == Ms + "RootNamespace" && Regex.IsMatch(field.Value, @"\A[A-Za-z_][A-Za-z0-9_.]*\z")) ||
                           (field.Name == Ms + "WindowsTargetPlatformVersion" && field.Value == sdk)));
                }
            } else if (section == 1 && kind == "PropertyGroup" && label == "Configuration") {
                Attrs(e, "Label", "Condition");
                Check(!application && new[] { null, Axis }.Contains((string)e.Attribute("Condition")));
                Fields(e, new Dictionary<string, string[]> {
                    { "ConfigurationType", new[] { "Application" } },
                    { "PlatformToolset", new[] { "v143", "$(DefaultPlatformToolset)" } },
                    { "UseDebugLibraries", new[] { "false" } },
                    { "CharacterSet", new[] { "Unicode", "MultiByte", "NotSet" } } });
                application = e.Element(Ms + "ConfigurationType") != null;
                Check(application);
            } else if (section == 2 && kind == "ItemDefinitionGroup") {
                Attrs(e, "Condition");
                Check(new[] { null, Axis }.Contains((string)e.Attribute("Condition")));
                foreach (var group in e.Elements()) {
                    Attrs(group);
                    if (group.Name == Ms + "ClCompile") {
                        Fields(group, new Dictionary<string, string[]> {
                            { "WarningLevel", new[] { "Level1", "Level2", "Level3", "Level4", "EnableAllWarnings" } },
                            { "LanguageStandard", new[] { "stdcpp14", "stdcpp17", "stdcpp20", "stdcpplatest" } },
                            { "DebugInformationFormat", new[] { "ProgramDatabase" } },
                            { "Optimization", new[] { "Disabled", "MinSpace", "MaxSpeed", "Full" } } });
                    } else {
                        Check(group.Name == Ms + "Link");
                        Fields(group, new Dictionary<string, string[]> {
                            { "SubSystem", new[] { "Console", "Windows" } },
                            { "GenerateDebugInformation", new[] { "true", "DebugFull" } },
                            { "ProgramDatabaseFile", new[] { "$(OutDir)$(TargetName).pdb" } } });
                    }
                }
            } else if (section == 2 && kind == "ItemGroup") {
                Attrs(e);
                foreach (var item in e.Elements()) {
                    Attrs(item, "Include");
                    string path = Relative((string)item.Attribute("Include") ?? "", false);
                    string ext = Path.GetExtension(path).ToLowerInvariant();
                    Check(!item.HasElements && String.IsNullOrWhiteSpace(item.Value) && SourceExtensions.Contains(ext));
                    if (item.Name == Ms + "ClCompile") {
                        Check(new[] { ".c", ".cc", ".cpp", ".cxx" }.Contains(ext));
                        units.Add(path);
                    } else Check(item.Name == Ms + "ClInclude");
                }
            } else Check(false);
        }
        Check(axis && application && section == 3 && units.Count > 0 &&
              units.Select(s => Path.GetFileNameWithoutExtension(s)).Distinct(StringComparer.OrdinalIgnoreCase).Count() == units.Count);
    }

    static void CopySources(string dir, string dest, ref long total, ref int count)
    {
        PlainPath(dir);
        foreach (var path in Directory.EnumerateFileSystemEntries(dir)) {
            Check(++count <= 20000);
            PlainPath(path);
            string name = Path.GetFileName(path);
            var to = Path.Combine(dest, name);
            if (Directory.Exists(path)) {
                // Hidden source-control/build metadata is not a compiler input;
                // the admitted literal item grammar cannot reference it.
                if (name.StartsWith(".", StringComparison.Ordinal)) continue;
                Component(name);
                Directory.CreateDirectory(to);
                CopySources(path, to, ref total, ref count);
            } else if (SourceExtensions.Contains(Path.GetExtension(name))) {
                Component(name);
                using (var src = File.OpenRead(path))
                using (var dst = File.Open(to, FileMode.CreateNew, FileAccess.Write, FileShare.None)) {
                    FileInfoByHandle info;
                    Check(GetFileInformationByHandle(src.SafeFileHandle, out info) && info.Links == 1);
                    total += src.Length;
                    Check(src.Length <= (64L << 20) && total <= (256L << 20));
                    src.CopyTo(dst);
                }
            }
        }
    }

    public static void Prepare(string src, string project, string sha, string sdk, string dest)
    {
        PlainPath(src);
        PlainPath(dest);
        Check(!Directory.EnumerateFileSystemEntries(dest).Any());
        string path = Path.Combine(src, Relative(project, true));
        Check(String.Equals(Path.GetExtension(path), ".vcxproj", StringComparison.OrdinalIgnoreCase));
        XDocument doc;
        using (var f = OpenFile(path, 1 << 20)) {
            using (var h = SHA256.Create())
                Check(BitConverter.ToString(h.ComputeHash(f)).Replace("-", "").ToLowerInvariant() == sha);
            f.Position = 0;
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null,
                                                   MaxCharactersInDocument = 1 << 20 };
            using (var reader = XmlReader.Create(f, settings)) doc = XDocument.Load(reader);
        }
        var units = new List<string>();
        Validate(doc.Root, sdk, units);
        string parent = Path.GetDirectoryName(path);
        for (string p = parent;; p = Path.GetDirectoryName(p)) {
            foreach (string hook in new[] { "Directory.Build.props", "Directory.Build.targets", "Directory.Build.rsp",
                                            "MSBuild.rsp", "Directory.Packages.props", "vcpkg.json" })
                Check(!File.Exists(Path.Combine(p, hook)));
            if (String.Equals(p, src, StringComparison.OrdinalIgnoreCase)) break;
        }
        Check(!File.Exists(path + ".user"));
        long total = 0; int count = 0;
        CopySources(parent, dest, ref total, ref count);
        foreach (var unit in units) Check(File.Exists(Path.Combine(dest, unit)));
        // Only the accepted root goes into the evaluated project (no external PIs, DTD,
        // user sheets, response files, executable tasks, or target-supplied imports).
        var link = new XElement(Ms + "Link", new XElement(Ms + "GenerateDebugInformation", "DebugFull"),
                               new XElement(Ms + "ProgramDatabaseFile", "$(OutDir)$(TargetName).pdb"));
        doc.Root.Elements().Last().AddBeforeSelf(new XElement(Ms + "ItemDefinitionGroup", link));
        doc.Root.Save(Path.Combine(dest, "worker.vcxproj"));
    }
}
