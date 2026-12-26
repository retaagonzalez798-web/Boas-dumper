// BSDumper.cpp - dumper de UE4 (>= 4.25, FNamePool >= 4.23) para iOS arm64, un solo archivo.
//
// Build (macOS + Xcode):
//   SDK=$(xcrun --sdk iphoneos --show-sdk-path)
//   xcrun --sdk iphoneos clang++ -arch arm64 -isysroot "$SDK" -miphoneos-version-min=14.0 \
//     -std=c++20 -O2 -fvisibility=hidden -dynamiclib -install_name @rpath/BSDumper.dylib \
//     -o BSDumper.dylib BSDumper.cpp && codesign -f -s - BSDumper.dylib
//
// Uso: inyecta BSDumper.dylib en el IPA DESCIFRADO (Sideloadly, TrollStore o jailbreak).
// Para ver la salida desde la app Archivos, agrega al Info.plist de la app:
//   UIFileSharingEnabled = true, LSSupportsOpeningDocumentsInPlace = true
// Salida: <app>/Documents/BSDump/{log.txt, identity.txt, objects.txt, classes.txt}
//
// 1) Primera ejecucion con MakeConfig() vacio: solo escribe identity.txt (UUID, base, tamano).
// 2) Rellena MakeConfig() con tus valores; sin expectedImageUuid o con UUID distinto no usa offsets.

#include <algorithm>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/vm_map.h>

namespace bs {

// ============================== CONFIG ==============================

template <class T> using Opt = std::optional<T>;

enum class ObjArrayLayout { Flat, Chunked };

// Offsets/RVA relativos al mach_header de la imagen objetivo.
// RVA = direccion en IDA - base de imagen en IDA (normalmente 0x100000000; confirmalo en Segments).
// nullopt = desconocido. 0 es un valor real.
struct BuildConfig {
    const char* buildLabel = "UNSET";
    const char* targetImageSubstring = nullptr;  // nullptr = ejecutable principal (imagen 0)
    const char* expectedImageUuid = nullptr;     // "XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX" mayusculas

    // FNamePool (UE >= 4.23)
    Opt<uint64_t> gnamesRva;
    bool gnamesRvaHoldsPointer = false;  // true: *(base+rva) es el puntero al FNamePool
    Opt<uint32_t> namePoolBlocksOffset;  // offset de Blocks[] dentro del FNamePool

    // GUObjectArray
    Opt<uint64_t> gobjectsRva;
    bool gobjectsRvaHoldsPointer = false;
    Opt<ObjArrayLayout> objArrayLayout;
    Opt<uint32_t> objObjectsOffsetInGObjects;  // offset del TUObjectArray dentro de FUObjectArray
    Opt<uint32_t> objArrayObjectsOffset;       // puntero Objects dentro del TUObjectArray
    Opt<uint32_t> objArrayNumElementsOffset;   // int32 NumElements
    Opt<uint32_t> objItemSize;                 // sizeof(FUObjectItem); el UObject* esta en +0

    // UObject
    Opt<uint32_t> uobjectClassOffset;
    Opt<uint32_t> uobjectNameOffset;
    Opt<uint32_t> uobjectOuterOffset;

    // UStruct / FField / FProperty (UE >= 4.25)
    Opt<uint32_t> ustructSuperOffset;
    Opt<uint32_t> ustructChildPropertiesOffset;
    Opt<uint32_t> ustructPropertiesSizeOffset;   // int32
    Opt<uint32_t> ffieldClassOffset;             // FFieldClass*
    Opt<uint32_t> ffieldNextOffset;
    Opt<uint32_t> ffieldNameOffset;              // FName
    Opt<uint32_t> ffieldClassNameOffset;         // FName dentro de FFieldClass
    Opt<uint32_t> fpropertyArrayDimOffset;       // int32
    Opt<uint32_t> fpropertyElementSizeOffset;    // int32
    Opt<uint32_t> fpropertyOffsetInternalOffset; // int32
};

inline BuildConfig MakeConfig() {
    BuildConfig c;
    // Rellena aqui desde tu analisis. Forma de ejemplo (NO son valores reales):
    // c.buildLabel = "BloodStrike <version>, de IDA";
    // c.expectedImageUuid = "....";
    // c.gnamesRva = 0x...;
    return c;
}

// ============================== MEMORIA ==============================

struct ImageInfo {
    std::string path;
    uintptr_t base = 0;  // direccion runtime del mach_header
    uint64_t size = 0;   // span de segmentos (sin __PAGEZERO)
    std::string uuid;
};

inline bool ReadRaw(uintptr_t address, void* out, size_t size) {
    if (address == 0 || size == 0) return false;
    vm_size_t got = 0;
    const kern_return_t kr = vm_read_overwrite(
        mach_task_self(), static_cast<vm_address_t>(address), static_cast<vm_size_t>(size),
        reinterpret_cast<vm_address_t>(out), &got);
    return kr == KERN_SUCCESS && got == size;
}

template <class T>
inline std::optional<T> Read(uintptr_t address) {
    T value{};
    if (!ReadRaw(address, &value, sizeof(T))) return std::nullopt;
    return value;
}

inline bool IsPlausiblePointer(uintptr_t p) {
    return p >= 0x10000 && p < 0x0001000000000000ULL && (p & 7) == 0;
}

inline std::optional<ImageInfo> DescribeImage(uint32_t index) {
    const mach_header* header = _dyld_get_image_header(index);
    const char* path = _dyld_get_image_name(index);
    if (!header || !path || header->magic != MH_MAGIC_64) return std::nullopt;

    const auto* mh = reinterpret_cast<const mach_header_64*>(header);
    ImageInfo info;
    info.path = path;
    info.base = reinterpret_cast<uintptr_t>(mh);

    const uint8_t* cursor = reinterpret_cast<const uint8_t*>(mh + 1);
    uint64_t lowest = UINT64_MAX, highest = 0;
    for (uint32_t i = 0; i < mh->ncmds; ++i) {
        const auto* lc = reinterpret_cast<const load_command*>(cursor);
        if (lc->cmdsize < sizeof(load_command)) return std::nullopt;
        if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const segment_command_64*>(lc);
            if (std::strncmp(seg->segname, "__PAGEZERO", 16) != 0) {
                lowest = std::min<uint64_t>(lowest, seg->vmaddr);
                highest = std::max<uint64_t>(highest, seg->vmaddr + seg->vmsize);
            }
        } else if (lc->cmd == LC_UUID) {
            const auto* u = reinterpret_cast<const uuid_command*>(lc);
            char buf[40];
            std::snprintf(buf, sizeof(buf),
                          "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                          u->uuid[0], u->uuid[1], u->uuid[2], u->uuid[3], u->uuid[4], u->uuid[5],
                          u->uuid[6], u->uuid[7], u->uuid[8], u->uuid[9], u->uuid[10], u->uuid[11],
                          u->uuid[12], u->uuid[13], u->uuid[14], u->uuid[15]);
            info.uuid = buf;
        }
        cursor += lc->cmdsize;
    }
    if (lowest == UINT64_MAX || highest <= lowest) return std::nullopt;
    info.size = highest - lowest;
    return info;
}

// ============================== UNREAL ==============================

// Constantes del codigo fuente de UE >= 4.23 (FNamePool). Confirmalas en tu build:
// si Lookup(0) no devuelve "None", alguna de estas o namePoolBlocksOffset esta mal.
inline constexpr uint32_t kNameBlockShift = 16;
inline constexpr uint32_t kNameBlockMask = 0xFFFF;
inline constexpr uint32_t kNameStride = 2;
inline constexpr uint32_t kNameMaxBlocks = 8192;
inline constexpr uint32_t kNameMaxLen = 1024;
inline constexpr uint32_t kFNameNumberOffset = 4;         // FName = {ComparisonIndex, Number}
inline constexpr uint32_t kElementsPerChunk = 64 * 1024;  // FChunkedFixedUObjectArray
inline constexpr uint32_t kMaxObjects = 8 * 1024 * 1024;

struct Need {
    const char* name;
    bool present;
};

inline std::vector<const char*> Missing(std::initializer_list<Need> needs) {
    std::vector<const char*> out;
    for (const Need& n : needs)
        if (!n.present) out.push_back(n.name);
    return out;
}

inline void AppendUtf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

inline std::string Utf16ToUtf8(const std::vector<char16_t>& in) {
    std::string out;
    for (size_t i = 0; i < in.size(); ++i) {
        uint32_t cp = in[i];
        if (cp >= 0xD800 && cp < 0xDC00 && i + 1 < in.size() && in[i + 1] >= 0xDC00 &&
            in[i + 1] < 0xE000) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (in[i + 1] - 0xDC00);
            ++i;
        }
        AppendUtf8(out, cp);
    }
    return out;
}

class NamePool {
public:
    NamePool(uintptr_t pool, uint32_t blocksOffset) : pool_(pool), blocksOffset_(blocksOffset) {}

    std::optional<std::string> Lookup(uint32_t index) {
        if (auto it = cache_.find(index); it != cache_.end()) return it->second;

        const uint32_t block = index >> kNameBlockShift;
        if (block >= kNameMaxBlocks) return std::nullopt;
        const auto blockBase =
            Read<uintptr_t>(pool_ + blocksOffset_ + uint64_t(block) * sizeof(uintptr_t));
        if (!blockBase || !IsPlausiblePointer(*blockBase)) return std::nullopt;

        const uintptr_t entry = *blockBase + uint64_t(index & kNameBlockMask) * kNameStride;
        const auto header = Read<uint16_t>(entry);
        if (!header) return std::nullopt;

        const bool wide = (*header & 1) != 0;
        const uint32_t len = *header >> 6;
        if (len == 0 || len > kNameMaxLen) return std::nullopt;

        std::string text;
        if (wide) {
            std::vector<char16_t> buf(len);
            if (!ReadRaw(entry + 2, buf.data(), size_t(len) * 2)) return std::nullopt;
            text = Utf16ToUtf8(buf);
        } else {
            text.resize(len);
            if (!ReadRaw(entry + 2, text.data(), len)) return std::nullopt;
        }
        cache_.emplace(index, text);
        return text;
    }

private:
    uintptr_t pool_;
    uint32_t blocksOffset_;
    std::unordered_map<uint32_t, std::string> cache_;
};

class ObjectArray {
public:
    ObjectArray(uintptr_t array, ObjArrayLayout layout, uint32_t objectsOffset,
                uint32_t numElementsOffset, uint32_t itemSize)
        : array_(array), layout_(layout), objectsOffset_(objectsOffset),
          numElementsOffset_(numElementsOffset), itemSize_(itemSize) {}

    uint32_t Count() const {
        const auto n = Read<int32_t>(array_ + numElementsOffset_);
        if (!n || *n < 0 || static_cast<uint32_t>(*n) > kMaxObjects) return 0;
        return static_cast<uint32_t>(*n);
    }

    uintptr_t Get(uint32_t i) {
        uintptr_t itemAddr = 0;
        if (layout_ == ObjArrayLayout::Flat) {
            if (!flatItems_) {
                const auto p = Read<uintptr_t>(array_ + objectsOffset_);
                if (!p || !IsPlausiblePointer(*p)) return 0;
                flatItems_ = *p;
            }
            itemAddr = flatItems_ + uint64_t(i) * itemSize_;
        } else {
            const uint32_t chunk = i / kElementsPerChunk;
            if (chunk != cachedChunk_) {
                cachedChunk_ = chunk;
                cachedChunkPtr_ = 0;
                const auto chunks = Read<uintptr_t>(array_ + objectsOffset_);
                if (chunks && IsPlausiblePointer(*chunks)) {
                    const auto cp = Read<uintptr_t>(*chunks + uint64_t(chunk) * sizeof(uintptr_t));
                    if (cp && IsPlausiblePointer(*cp)) cachedChunkPtr_ = *cp;
                }
            }
            if (!cachedChunkPtr_) return 0;
            itemAddr = cachedChunkPtr_ + uint64_t(i % kElementsPerChunk) * itemSize_;
        }
        const auto obj = Read<uintptr_t>(itemAddr);
        return (obj && IsPlausiblePointer(*obj)) ? *obj : 0;
    }

private:
    uintptr_t array_;
    ObjArrayLayout layout_;
    uint32_t objectsOffset_, numElementsOffset_, itemSize_;
    uintptr_t flatItems_ = 0;
    uint32_t cachedChunk_ = UINT32_MAX;
    uintptr_t cachedChunkPtr_ = 0;
};

class UEReader {
public:
    UEReader(NamePool& pool, uint32_t classOff, uint32_t nameOff, uint32_t outerOff)
        : pool_(pool), classOff_(classOff), nameOff_(nameOff), outerOff_(outerOff) {}

    uintptr_t PtrAt(uintptr_t addr) const {
        const auto p = Read<uintptr_t>(addr);
        return (p && IsPlausiblePointer(*p)) ? *p : 0;
    }

    std::optional<std::string> FNameAt(uintptr_t addr) {
        const auto index = Read<uint32_t>(addr);
        const auto number = Read<uint32_t>(addr + kFNameNumberOffset);
        if (!index || !number) return std::nullopt;
        auto s = pool_.Lookup(*index);
        if (!s) return std::nullopt;
        if (*number != 0) *s += "_" + std::to_string(*number - 1);
        return s;
    }

    std::optional<std::string> NameOf(uintptr_t obj) { return FNameAt(obj + nameOff_); }
    uintptr_t ClassOf(uintptr_t obj) const { return PtrAt(obj + classOff_); }
    uintptr_t OuterOf(uintptr_t obj) const { return PtrAt(obj + outerOff_); }

    std::string ClassNameOf(uintptr_t obj) {
        const uintptr_t cls = ClassOf(obj);
        return cls ? NameOf(cls).value_or("?") : "?";
    }

    // "Clase Outer.Outer.Nombre"
    std::string FullName(uintptr_t obj) {
        std::vector<std::string> parts;
        uintptr_t cur = obj;
        for (int depth = 0; cur && depth < 32; ++depth) {
            parts.push_back(NameOf(cur).value_or("?"));
            cur = OuterOf(cur);
        }
        std::string out = ClassNameOf(obj) + " ";
        for (size_t i = parts.size(); i-- > 0;) {
            out += parts[i];
            if (i) out += ".";
        }
        return out;
    }

private:
    NamePool& pool_;
    uint32_t classOff_, nameOff_, outerOff_;
};

// ============================== DUMPER ==============================

namespace {

std::FILE* gLog = nullptr;

void Log(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
void Log(const char* fmt, ...) {
    if (!gLog) return;
    va_list args;
    va_start(args, fmt);
    std::vfprintf(gLog, fmt, args);
    va_end(args);
    std::fputc('\n', gLog);
    std::fflush(gLog);
}

void LogMissing(const char* stage, const std::vector<const char*>& missing) {
    std::string list;
    for (const char* m : missing) list += std::string(list.empty() ? "" : ", ") + m;
    Log("stage '%s' blocked, config fields unset: %s", stage, list.c_str());
}

std::filesystem::path OutputDir() {
    const char* home = std::getenv("HOME");
    std::filesystem::path p = home ? home : "/tmp";
    p /= "Documents";
    p /= "BSDump";
    std::error_code ec;
    std::filesystem::create_directories(p, ec);
    return p;
}

std::optional<ImageInfo> FindTargetImage(const BuildConfig& cfg) {
    if (!cfg.targetImageSubstring) return DescribeImage(0);
    const uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; ++i) {
        auto info = DescribeImage(i);
        if (info && info->path.find(cfg.targetImageSubstring) != std::string::npos) return info;
    }
    return std::nullopt;
}

void WriteIdentity(const std::filesystem::path& dir, const ImageInfo& target) {
    std::ofstream out(dir / "identity.txt");
    char line[1024];
    std::snprintf(line, sizeof(line),
                  "TARGET path=%s base=0x%llx size=0x%llx uuid=%s\n"
                  "RVA = (direccion en IDA) - (base de imagen en IDA, normalmente 0x100000000)\n\n"
                  "ALL IMAGES\n",
                  target.path.c_str(), (unsigned long long)target.base,
                  (unsigned long long)target.size, target.uuid.c_str());
    out << line;
    const uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; ++i) {
        if (auto info = DescribeImage(i)) {
            std::snprintf(line, sizeof(line), "%u base=0x%llx size=0x%llx uuid=%s %s\n", i,
                          (unsigned long long)info->base, (unsigned long long)info->size,
                          info->uuid.c_str(), info->path.c_str());
            out << line;
        }
    }
}

std::optional<uintptr_t> ResolveGlobal(const ImageInfo& img, Opt<uint64_t> rva, bool holdsPointer) {
    if (!rva || *rva >= img.size) return std::nullopt;
    uintptr_t addr = img.base + static_cast<uintptr_t>(*rva);
    if (holdsPointer) {
        const auto p = Read<uintptr_t>(addr);
        if (!p || !IsPlausiblePointer(*p)) return std::nullopt;
        addr = *p;
    }
    return addr;
}

void DumpStruct(UEReader& ue, const BuildConfig& cfg, uintptr_t obj, std::ofstream& out) {
    char buf[512];
    const uintptr_t super = ue.PtrAt(obj + *cfg.ustructSuperOffset);
    const auto size = Read<int32_t>(obj + *cfg.ustructPropertiesSizeOffset);
    const std::string superName = super ? ue.NameOf(super).value_or("?") : "-";
    std::snprintf(buf, sizeof(buf), "%s : %s  // size=0x%x\n", ue.FullName(obj).c_str(),
                  superName.c_str(), size ? *size : 0);
    out << buf;

    uintptr_t field = ue.PtrAt(obj + *cfg.ustructChildPropertiesOffset);
    for (int n = 0; field && n < 4096; ++n) {
        const std::string fname = ue.FNameAt(field + *cfg.ffieldNameOffset).value_or("?");
        const uintptr_t fcls = ue.PtrAt(field + *cfg.ffieldClassOffset);
        std::string tname = "?";
        if (fcls) tname = ue.FNameAt(fcls + *cfg.ffieldClassNameOffset).value_or("?");
        const auto off = Read<int32_t>(field + *cfg.fpropertyOffsetInternalOffset);
        const auto esz = Read<int32_t>(field + *cfg.fpropertyElementSizeOffset);
        const auto dim = Read<int32_t>(field + *cfg.fpropertyArrayDimOffset);
        std::snprintf(buf, sizeof(buf), "    +0x%04x %s (%s) size=0x%x dim=%d\n", off ? *off : -1,
                      fname.c_str(), tname.c_str(), esz ? *esz : 0, dim ? *dim : 0);
        out << buf;
        field = ue.PtrAt(field + *cfg.ffieldNextOffset);
    }
    out << "\n";
}

void Run() {
    const BuildConfig cfg = MakeConfig();
    const auto dir = OutputDir();
    gLog = std::fopen((dir / "log.txt").c_str(), "a");
    Log("BSDumper start, build label: %s", cfg.buildLabel);

    const auto image = FindTargetImage(cfg);
    if (!image) { Log("target image not found"); return; }
    WriteIdentity(dir, *image);
    Log("identity.txt written (uuid=%s)", image->uuid.c_str());

    if (!cfg.gnamesRva && !cfg.gobjectsRva) { Log("config empty: identity only"); return; }
    if (!cfg.expectedImageUuid) { Log("expectedImageUuid unset: refusing to use offsets"); return; }
    if (image->uuid != cfg.expectedImageUuid) {
        Log("UUID mismatch: running=%s expected=%s", image->uuid.c_str(), cfg.expectedImageUuid);
        return;
    }

    if (auto m = Missing({{"gnamesRva", cfg.gnamesRva.has_value()},
                          {"namePoolBlocksOffset", cfg.namePoolBlocksOffset.has_value()},
                          {"gobjectsRva", cfg.gobjectsRva.has_value()},
                          {"objArrayLayout", cfg.objArrayLayout.has_value()},
                          {"objObjectsOffsetInGObjects", cfg.objObjectsOffsetInGObjects.has_value()},
                          {"objArrayObjectsOffset", cfg.objArrayObjectsOffset.has_value()},
                          {"objArrayNumElementsOffset", cfg.objArrayNumElementsOffset.has_value()},
                          {"objItemSize", cfg.objItemSize.has_value()},
                          {"uobjectClassOffset", cfg.uobjectClassOffset.has_value()},
                          {"uobjectNameOffset", cfg.uobjectNameOffset.has_value()},
                          {"uobjectOuterOffset", cfg.uobjectOuterOffset.has_value()}});
        !m.empty()) {
        LogMissing("objects", m);
        return;
    }

    const auto poolAddr = ResolveGlobal(*image, cfg.gnamesRva, cfg.gnamesRvaHoldsPointer);
    const auto gobjAddr = ResolveGlobal(*image, cfg.gobjectsRva, cfg.gobjectsRvaHoldsPointer);
    if (!poolAddr || !gobjAddr) { Log("GNames/GObjects RVA does not resolve inside the image"); return; }

    NamePool pool(*poolAddr, *cfg.namePoolBlocksOffset);
    ObjectArray objects(*gobjAddr + *cfg.objObjectsOffsetInGObjects, *cfg.objArrayLayout,
                        *cfg.objArrayObjectsOffset, *cfg.objArrayNumElementsOffset,
                        *cfg.objItemSize);
    UEReader ue(pool, *cfg.uobjectClassOffset, *cfg.uobjectNameOffset, *cfg.uobjectOuterOffset);

    // Espera hasta 180 s a que "None" resuelva y el conteo de objetos se estabilice.
    bool ready = false;
    uint32_t last = 0;
    int stable = 0;
    for (int tick = 0; tick < 90 && !ready; ++tick) {
        const auto none = pool.Lookup(0);
        const uint32_t count = objects.Count();
        if (none && *none == "None" && count > 1000) {
            stable = (count == last) ? stable + 1 : 0;
            ready = stable >= 5;
        }
        last = count;
        if (!ready) std::this_thread::sleep_for(std::chrono::seconds(2));
    }
    if (!ready) {
        Log("not ready: name 0 != \"None\" or object count never stabilised (count=%u)", last);
        return;
    }

    const bool structsEnabled =
        Missing({{"ustructSuperOffset", cfg.ustructSuperOffset.has_value()},
                 {"ustructChildPropertiesOffset", cfg.ustructChildPropertiesOffset.has_value()},
                 {"ustructPropertiesSizeOffset", cfg.ustructPropertiesSizeOffset.has_value()},
                 {"ffieldClassOffset", cfg.ffieldClassOffset.has_value()},
                 {"ffieldNextOffset", cfg.ffieldNextOffset.has_value()},
                 {"ffieldNameOffset", cfg.ffieldNameOffset.has_value()},
                 {"ffieldClassNameOffset", cfg.ffieldClassNameOffset.has_value()},
                 {"fpropertyArrayDimOffset", cfg.fpropertyArrayDimOffset.has_value()},
                 {"fpropertyElementSizeOffset", cfg.fpropertyElementSizeOffset.has_value()},
                 {"fpropertyOffsetInternalOffset", cfg.fpropertyOffsetInternalOffset.has_value()}})
            .empty();
    if (!structsEnabled) Log("classes.txt skipped: struct/property offsets unset");

    std::ofstream objOut(dir / "objects.txt");
    std::ofstream clsOut;
    if (structsEnabled) clsOut.open(dir / "classes.txt");

    const uint32_t total = objects.Count();
    uint32_t seen = 0, named = 0, structs = 0;
    char buf[64];
    for (uint32_t i = 0; i < total; ++i) {
        const uintptr_t obj = objects.Get(i);
        if (!obj) continue;
        ++seen;
        const std::string full = ue.FullName(obj);
        if (full.rfind("? ", 0) != 0) ++named;
        std::snprintf(buf, sizeof(buf), "[%u] 0x%llx ", i, (unsigned long long)obj);
        objOut << buf << full << "\n";
        if (structsEnabled) {
            const std::string cn = ue.ClassNameOf(obj);
            if (cn == "Class" || cn == "ScriptStruct") {
                DumpStruct(ue, cfg, obj, clsOut);
                ++structs;
            }
        }
    }
    Log("done: slots=%u objects=%u named=%u structs=%u", total, seen, named, structs);
    if (seen == 0 || named * 2 < seen)
        Log("WARNING: under 50%% of objects resolved a name; uobject offsets or FName layout are probably wrong");
}

}  // namespace
}  // namespace bs

__attribute__((constructor)) static void BsEntry() {
    std::thread([] { bs::Run(); }).detach();
}
