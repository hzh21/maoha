#!/bin/bash
# 构建脚本：apktool 打包 + Java 编译的 MeshDiscovery 作为 classes2.dex 合并
set -e

WORK="/c/Users/Administrator/Projects/maoha/work"
JDK="/c/Users/Administrator/Projects/maoha/work/tools/jdk-17.0.13+11/bin"
SDK="/c/Android/build-tools/35.0.0"
AJAR="C:/Android/platforms/android-35/android.jar"
PY="C:/Users/Administrator/.workbuddy/binaries/python/versions/3.13.12/python.exe"

export PATH="$JDK:$PATH"
cd "$WORK"

echo "[1/6] javac"
rm -rf javaout dexout
mkdir -p javaout dexout
javac -encoding UTF-8 --release 8 -cp "$AJAR" -d javaout \
  javasrc/com/maoha/mesh/MeshDiscovery.java \
  javasrc/com/maoha/mesh/CloudConfig.java

echo "[2/6] d8"
"$SDK/d8.bat" --lib "$AJAR" --min-api 16 --output dexout \
  javaout/com/maoha/mesh/MeshDiscovery.class \
  javaout/com/maoha/mesh/CloudConfig.class

echo "[3/6] apktool b"
java -jar tools/apktool.jar b -f -o out_unsigned.apk decoded >/dev/null

echo "[4/6] append classes2.dex"
"$PY" - <<'PYEOF'
import zipfile, shutil
shutil.copy('out_unsigned.apk', 'out_multi.apk')
z = zipfile.ZipFile('out_multi.apk', 'a', zipfile.ZIP_DEFLATED)
z.write('dexout/classes.dex', 'classes2.dex')
z.close()
PYEOF

echo "[5/6] zipalign + sign"
# 签名密钥不随仓库分发：自己生成一个放到 work/maoha.keystore，
# 口令通过环境变量传入（KS_PASS），避免写进脚本：
#   keytool -genkeypair -keystore maoha.keystore -alias maoha \
#       -keyalg RSA -keysize 2048 -validity 10000 -storepass "$KS_PASS" -keypass "$KS_PASS"
: "${KS_PASS:?需要先 export KS_PASS=<keystore 口令>}"
"$SDK/zipalign.exe" -f 4 out_multi.apk out_multi_aligned.apk
"$SDK/apksigner.bat" sign --ks maoha.keystore --ks-pass env:KS_PASS \
  --key-pass env:KS_PASS --ks-key-alias maoha \
  --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true \
  --out ../com.maoha.controller.mesh.apk out_multi_aligned.apk

echo "[6/6] verify"
"$SDK/apksigner.bat" verify ../com.maoha.controller.mesh.apk && echo "BUILD OK"
