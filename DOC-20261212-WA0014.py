#!/usr/bin/env python3
"""Patches the freshly generated android/ folder for Barq (Firebase, Maps, desugaring, permissions)."""
import glob, os, re, sys

def read(p): return open(p, encoding="utf-8").read()
def write(p, s): open(p, "w", encoding="utf-8").write(s)
def first(*pats):
    for p in pats:
        m = glob.glob(p, recursive=True)
        if m: return m[0]
    sys.exit(f"NOT FOUND: {pats}")

# ---- settings: google-services plugin ----
settings = first("android/settings.gradle.kts", "android/settings.gradle")
s = read(settings)
kts = settings.endswith(".kts")
gms = ('    id("com.google.gms.google-services") version "4.4.2" apply false\n' if kts
       else '    id "com.google.gms.google-services" version "4.4.2" apply false\n')
if "google-services" not in s:
    s2 = re.sub(r'(\n\s*id\(?\s*"com\.android\.application"\)?[^\n]*\n)', lambda m: m.group(1) + gms, s, count=1)
    if s2 == s: sys.exit("settings: could not find com.android.application plugin line")
    write(settings, s2)

# ---- app build file ----
app = first("android/app/build.gradle.kts", "android/app/build.gradle")
a = read(app)
kts = app.endswith(".kts")
if "google-services" not in a:
    line = '    id("com.google.gms.google-services")\n' if kts else '    id "com.google.gms.google-services"\n'
    a2 = re.sub(r'(\n\s*id\(?\s*"dev\.flutter\.flutter-gradle-plugin"\)?[^\n]*\n)', lambda m: m.group(1) + line, a, count=1)
    if a2 == a: sys.exit("app: could not find flutter plugin line")
    a = a2

# minSdk -> 23
a = re.sub(r'minSdk(Version)?\s*=?\s*(flutter\.minSdkVersion|\d+)',
           'minSdk = 23' if kts else 'minSdkVersion 23', a, count=1)

# desugaring
if "coreLibraryDesugaringEnabled" not in a:
    flag = "isCoreLibraryDesugaringEnabled = true" if kts else "coreLibraryDesugaringEnabled true"
    a2 = re.sub(r'(compileOptions\s*\{)', lambda m: m.group(1) + "\n        " + flag, a, count=1)
    if a2 == a: sys.exit("app: no compileOptions block")
    a = a2
if "desugar_jdk_libs" not in a:
    dep = ('\ndependencies {\n    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.4")\n}\n' if kts
           else '\ndependencies {\n    coreLibraryDesugaring "com.android.tools:desugar_jdk_libs:2.1.4"\n}\n')
    a += dep
write(app, a)

# ---- manifest ----
man = "android/app/src/main/AndroidManifest.xml"
m = read(man)
perms = ["INTERNET","CAMERA","RECORD_AUDIO","MODIFY_AUDIO_SETTINGS","ACCESS_FINE_LOCATION",
         "ACCESS_COARSE_LOCATION","READ_CONTACTS","USE_BIOMETRIC","POST_NOTIFICATIONS",
         "BLUETOOTH","BLUETOOTH_CONNECT","READ_MEDIA_IMAGES","READ_MEDIA_VIDEO","READ_MEDIA_AUDIO",
         "VIBRATE","RECEIVE_BOOT_COMPLETED","WAKE_LOCK"]
block = "".join(f'    <uses-permission android:name="android.permission.{p}"/>\n' for p in perms)
if "android.permission.CAMERA" not in m:
    m = re.sub(r'(<manifest[^>]*>\n)', lambda x: x.group(1) + block, m, count=1)
write(man, m)

# ---- MainActivity: local_auth needs FlutterFragmentActivity ----
for p in glob.glob("android/app/src/main/**/MainActivity.*", recursive=True):
    t = read(p)
    t = t.replace("io.flutter.embedding.android.FlutterActivity", "io.flutter.embedding.android.FlutterFragmentActivity")
    t = re.sub(r'\bFlutterActivity\b', 'FlutterFragmentActivity', t)
    write(p, t)

# ---- release signing (only when a keystore is provided) ----
if os.path.exists("android/app/release.jks") and os.environ.get("KEYSTORE_PASSWORD"):
    a = read(app)
    kts = app.endswith(".kts")
    if "signingConfigs {" not in a:
        if kts:
            block = (
                '    signingConfigs {\n'
                '        create("release") {\n'
                '            storeFile = file("release.jks")\n'
                '            storePassword = System.getenv("KEYSTORE_PASSWORD")\n'
                '            keyAlias = "barq"\n'
                '            keyPassword = System.getenv("KEYSTORE_PASSWORD")\n'
                '        }\n'
                '    }\n\n')
        else:
            block = (
                '    signingConfigs {\n'
                '        release {\n'
                '            storeFile file("release.jks")\n'
                '            storePassword System.getenv("KEYSTORE_PASSWORD")\n'
                '            keyAlias "barq"\n'
                '            keyPassword System.getenv("KEYSTORE_PASSWORD")\n'
                '        }\n'
                '    }\n\n')
        a2 = re.sub(r'(\n\s*)(buildTypes\s*\{)', lambda m: "\n" + block + "    buildTypes {", a, count=1)
        if a2 == a: sys.exit("app: no buildTypes block")
        a = a2
    new_cfg = 'signingConfig = signingConfigs.getByName("release")' if kts else 'signingConfig signingConfigs.release'
    a2 = re.sub(r'signingConfig\s*=?\s*signingConfigs(\.getByName\("debug"\)|\.debug)', new_cfg, a)
    if a2 == a and new_cfg not in a: sys.exit("app: could not switch release signingConfig")
    write(app, a2)
    print("release signing configured")

print("android/ patched OK")
