// KaaSpoofer v9 - Zygisk + inline native hook (Dobby)
#include <jni.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <android/log.h>
#include <string>
#include <vector>
#include "zygisk.hpp"
#include "dobby.h"

#define LOG(...) __android_log_print(ANDROID_LOG_INFO, "KaaSpoof", __VA_ARGS__)
#define CFG "/data/adb/kaaspoof/config.txt"

struct Cfg {
  std::string soc, cpuname, vendor, plat, hw, glr, glv, vkid, vkname;
  std::string brand, manu, model, dev, product, board;
  bool any() const { return !(soc.empty() && glr.empty() && model.empty() && vkname.empty()); }
};
static Cfg g;

static std::vector<std::string> split(const std::string& s) {
  std::vector<std::string> o; std::string c;
  for (char ch : s) { if (ch == '|') { o.push_back(c); c.clear(); } else c += ch; }
  o.push_back(c); return o;
}

// ---------- property spoof ----------
static const char* spoofProp(const char* n) {
  if (!n) return nullptr;
  struct { const char* k; const std::string* v; } t[] = {
    {"ro.soc.model", &g.soc}, {"ro.soc.manufacturer", &g.vendor},
    {"ro.board.platform", &g.plat}, {"ro.hardware", &g.hw},
    {"ro.hardware.chipname", &g.soc}, {"ro.product.board", &g.board},
    {"ro.product.model", &g.model}, {"ro.product.brand", &g.brand},
    {"ro.product.manufacturer", &g.manu}, {"ro.product.device", &g.dev},
    {"ro.product.name", &g.product},
  };
  for (auto& e : t) {
    if (e.v->empty()) continue;
    if (!strcmp(n, e.k)) return e.v->c_str();
    // ro.product.<partition>.model dst
    if (!strncmp(n, "ro.product.", 11)) {
      const char* last = strrchr(n, '.');
      if (last && !strcmp(e.k + 10, last) && strlen(e.k) > 11) return e.v->c_str();
    }
  }
  return nullptr;
}

static int (*o_prop_get)(const char*, char*);
static int h_prop_get(const char* n, char* v) {
  int r = o_prop_get(n, v);
  if (const char* s = spoofProp(n)) { strlcpy(v, s, PROP_VALUE_MAX); return (int)strlen(v); }
  return r;
}

typedef void (*cb_t)(void*, const char*, const char*, uint32_t);
struct CbCtx { cb_t cb; void* cookie; };
static void wrapCb(void* c, const char* name, const char* value, uint32_t ser) {
  CbCtx* x = (CbCtx*)c;
  const char* s = spoofProp(name);
  x->cb(x->cookie, name, s ? s : value, ser);
}
static void (*o_read_cb)(const prop_info*, cb_t, void*);
static void h_read_cb(const prop_info* pi, cb_t cb, void* cookie) {
  CbCtx x{cb, cookie};
  o_read_cb(pi, wrapCb, &x);
}

// ---------- cpuinfo spoof ----------
static int fakeCpuinfo() {
  int fd = (int)syscall(__NR_memfd_create, "cpuinfo", 0);
  if (fd < 0) return -1;
  std::string t;
  char b[256];
  for (int i = 0; i < 8; i++) {
    snprintf(b, sizeof b, "processor\t: %d\nBogoMIPS\t: 38.40\nFeatures\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x1\nCPU part\t: 0xd80\nCPU revision\t: 0\n\n", i);
    t += b;
  }
  snprintf(b, sizeof b, "Hardware\t: Qualcomm Technologies, Inc %s\n", g.soc.c_str());
  t += b;
  write(fd, t.data(), t.size()); lseek(fd, 0, SEEK_SET);
  return fd;
}
static bool isCpuinfo(const char* p) { return p && !strcmp(p, "/proc/cpuinfo"); }

static int (*o_open)(const char*, int, ...);
static int h_open(const char* p, int fl, ...) {
  va_list a; va_start(a, fl); mode_t m = va_arg(a, int); va_end(a);
  if (isCpuinfo(p) && !g.soc.empty()) { int f = fakeCpuinfo(); if (f >= 0) return f; }
  return o_open(p, fl, m);
}
static int (*o_openat)(int, const char*, int, ...);
static int h_openat(int d, const char* p, int fl, ...) {
  va_list a; va_start(a, fl); mode_t m = va_arg(a, int); va_end(a);
  if (isCpuinfo(p) && !g.soc.empty()) { int f = fakeCpuinfo(); if (f >= 0) return f; }
  return o_openat(d, p, fl, m);
}
static FILE* (*o_fopen)(const char*, const char*);
static FILE* h_fopen(const char* p, const char* m) {
  if (isCpuinfo(p) && !g.soc.empty()) { int f = fakeCpuinfo(); if (f >= 0) return fdopen(f, "r"); }
  return o_fopen(p, m);
}

// ---------- GLES ----------
static const unsigned char* (*o_glGetString)(unsigned int);
static const unsigned char* h_glGetString(unsigned int n) {
  if (n == 0x1F01 && !g.glr.empty()) return (const unsigned char*)g.glr.c_str();   // GL_RENDERER
  if (n == 0x1F00 && !g.glv.empty()) return (const unsigned char*)g.glv.c_str();   // GL_VENDOR
  return o_glGetString(n);
}

// ---------- Vulkan ----------
struct VkPP { uint32_t api, drv, vendor, device, type; char name[256]; };
static void fixVk(VkPP* p);
static void (*o_vkPP)(void*, VkPP*);
static void h_vkPP(void* d, VkPP* p) { o_vkPP(d, p); fixVk(p); }
static void (*o_vkPP2)(void*, void*);
static void (*o_vkPP2K)(void*, void*);
static uint32_t vkIdNum() { return (uint32_t)strtoul(g.vkid.c_str(), nullptr, 16); }
static void fixVk(VkPP* p) {
  if (!g.vkname.empty()) strlcpy(p->name, g.vkname.c_str(), sizeof p->name);
  if (!g.vkid.empty()) p->device = vkIdNum();
}
static void h_vkPP2(void* d, void* s) { o_vkPP2(d, s); fixVk((VkPP*)((char*)s + 16)); }
static void h_vkPP2K(void* d, void* s) { o_vkPP2K(d, s); fixVk((VkPP*)((char*)s + 16)); }

template <class F> static void hook(void* t, void* h, F* orig, const char* nm) {
  if (!t) return;
  typedef int (*hook_fn)(void*, void*, void*);
  if (((hook_fn)DobbyHook)(t, h, (void*)orig) == 0) LOG("hooked %s", nm);
}
static void* sym(const char* lib, const char* s) {
  void* h = lib ? dlopen(lib, RTLD_NOW | RTLD_NOLOAD) : RTLD_DEFAULT;
  if (!h && lib) h = dlopen(lib, RTLD_NOW);
  return h ? dlsym(h, s) : nullptr;
}

static void installHooks() {
  hook(sym(nullptr, "__system_property_get"), (void*)h_prop_get, &o_prop_get, "prop_get");
  hook(sym(nullptr, "__system_property_read_callback"), (void*)h_read_cb, &o_read_cb, "prop_read_cb");
  hook(sym(nullptr, "open"), (void*)h_open, &o_open, "open");
  hook(sym(nullptr, "openat"), (void*)h_openat, &o_openat, "openat");
  hook(sym(nullptr, "fopen"), (void*)h_fopen, &o_fopen, "fopen");
  if (!g.glr.empty() || !g.glv.empty()) {
    hook(sym("libGLESv2.so", "glGetString"), (void*)h_glGetString, &o_glGetString, "glGetString");
  }
  if (!g.vkname.empty() || !g.vkid.empty()) {
    hook(sym("libvulkan.so", "vkGetPhysicalDeviceProperties"), (void*)h_vkPP, &o_vkPP, "vkGPDP");
    hook(sym("libvulkan.so", "vkGetPhysicalDeviceProperties2"), (void*)h_vkPP2, &o_vkPP2, "vkGPDP2");
    hook(sym("libvulkan.so", "vkGetPhysicalDeviceProperties2KHR"), (void*)h_vkPP2K, &o_vkPP2K, "vkGPDP2KHR");
  }
}

// ---------- Java Build fields ----------
static void setStr(JNIEnv* e, jclass c, const char* f, const std::string& v) {
  if (v.empty()) return;
  jfieldID id = e->GetStaticFieldID(c, f, "Ljava/lang/String;");
  if (!id) { e->ExceptionClear(); return; }
  jstring s = e->NewStringUTF(v.c_str());
  e->SetStaticObjectField(c, id, s);
}
static void spoofBuild(JNIEnv* e) {
  jclass c = e->FindClass("android/os/Build");
  if (!c) { e->ExceptionClear(); return; }
  setStr(e, c, "BRAND", g.brand); setStr(e, c, "MANUFACTURER", g.manu);
  setStr(e, c, "MODEL", g.model); setStr(e, c, "DEVICE", g.dev);
  setStr(e, c, "PRODUCT", g.product); setStr(e, c, "BOARD", g.board);
  setStr(e, c, "HARDWARE", g.hw); setStr(e, c, "SOC_MODEL", g.soc);
  setStr(e, c, "SOC_MANUFACTURER", g.vendor);
}

// ---------- Zygisk ----------
class Mod : public zygisk::ModuleBase {
  zygisk::Api* api; JNIEnv* env; bool on = false;
 public:
  void onLoad(zygisk::Api* a, JNIEnv* e) override { api = a; env = e; }
  void preAppSpecialize(zygisk::AppSpecializeArgs* args) override {
    const char* pn = env->GetStringUTFChars(args->nice_name, nullptr);
    std::string pkg = pn ? pn : "";
    if (pn) env->ReleaseStringUTFChars(args->nice_name, pn);
    size_t c = pkg.find(':'); if (c != std::string::npos) pkg = pkg.substr(0, c);
    int fd = api->connectCompanion();
    if (fd >= 0) {
      uint32_t n = pkg.size(); write(fd, &n, 4); write(fd, pkg.data(), n);
      uint32_t m = 0; read(fd, &m, 4);
      if (m > 0 && m < 8192) {
        std::string line(m, 0); size_t got = 0;
        while (got < m) { ssize_t r = read(fd, &line[got], m - got); if (r <= 0) break; got += r; }
        auto f = split(line);
        auto at = [&](size_t i) { return i < f.size() ? f[i] : std::string(); };
        g.soc = at(2); g.cpuname = at(3); g.vendor = at(4); g.plat = at(5); g.hw = at(6);
        g.glr = at(7); g.glv = at(8); g.vkid = at(9); g.vkname = at(10);
        g.brand = at(14); g.manu = at(15); g.model = at(16); g.dev = at(17);
        g.product = at(19); g.board = at(20);
        on = g.any();
      }
      close(fd);
    }
    if (!on) api->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
  }
  void postAppSpecialize(const zygisk::AppSpecializeArgs*) override {
    if (!on) return;
    spoofBuild(env);
    installHooks();
    LOG("active: soc=%s gpu=%s model=%s", g.soc.c_str(), g.glr.c_str(), g.model.c_str());
  }
};

static void companion(int fd) {
  uint32_t n = 0; if (read(fd, &n, 4) != 4 || n == 0 || n > 512) return;
  std::string pkg(n, 0); if (read(fd, &pkg[0], n) != (ssize_t)n) return;
  std::string out;
  if (FILE* f = fopen(CFG, "r")) {
    char buf[4096];
    while (fgets(buf, sizeof buf, f)) {
      std::string l(buf);
      while (!l.empty() && (l.back() == '\n' || l.back() == '\r')) l.pop_back();
      if (l.compare(0, pkg.size() + 1, pkg + "|") == 0) {
        auto f2 = split(l);
        if (f2.size() > 1 && f2[1] == "1") out = l;
        break;
      }
    }
    fclose(f);
  }
  uint32_t m = out.size(); write(fd, &m, 4); if (m) write(fd, out.data(), m);
}

REGISTER_ZYGISK_MODULE(Mod)
REGISTER_ZYGISK_COMPANION(companion)
