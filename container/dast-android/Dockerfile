# dast-android worker 增量层：Android 运行时测试能力（headless 模拟器，KVM）。
#
# 模式与平台 worker 增量发布一致（参照 .local-deployment/build/<tag>/worker/Dockerfile）：
# FROM 当前部署的 dast worker release tag，追加能力层，产出独立的
# cyberagent-dast-android-worker:release-<ts> 系列；平台 worker 升级时换 ARG rebase。
#
# 内容：JRE 无需（emulator/adb 自带运行时）、emulator + platform-tools、
# google_apis x86_64 系统镜像【展开直拷】，预置 AVD pi_android。
# google_apis 版含 ndk_translation，可装 arm64-only 国产 APK（default 版实测 NO_MATCHING_ABIS）。
# system.img 为稀疏 ext4；构建层不保留稀疏洞，展开直拷即接受 3.4G 层体积，换取零启动延迟。
# cmdline-tools（sdkmanager/avdmanager，295M）仅构建期需要，不进镜像。

ARG DAST_WORKER_IMAGE=cyberagent-dast-worker:release-20261112-224519
FROM ${DAST_WORKER_IMAGE}

ENV ANDROID_HOME=/opt/android-sdk \
    ANDROID_SDK_ROOT=/opt/android-sdk \
    ANDROID_AVD_HOME=/opt/android-avd \
    ANDROID_EMULATOR_USE_SYSTEM_LIBS=1
ENV PATH="${ANDROID_HOME}/platform-tools:${ANDROID_HOME}/emulator:${PATH}"

# headless emulator 运行时依赖（-no-window -gpu swiftshader_indirect）
RUN apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
       unzip \
       libx11-6 libxcb1 libxext6 libxrender1 libxtst6 libxi6 \
       libnss3 libasound2 libgl1 libegl1 \
    && rm -rf /var/lib/apt/lists/*

# SDK：emulator + platform-tools + 展开的 google_apis 系统镜像 + licenses
COPY sdk/ ${ANDROID_HOME}/

# 预置 AVD（avdmanager 管道模式不落 .ini，ini 手工提供；config.ini 为实测可启动版本）
COPY avd/pi_android.ini ${ANDROID_AVD_HOME}/pi_android.ini
COPY avd/pi_android.avd/ ${ANDROID_AVD_HOME}/pi_android.avd/
RUN chmod -R a+rwX "${ANDROID_AVD_HOME}"

# 构建期自检
RUN adb --version | head -1 && emulator -version | head -1 \
    && test -f "${ANDROID_HOME}/system-images/android-35/google_apis/x86_64/system.img" \
    && test -f "${ANDROID_AVD_HOME}/pi_android.avd/config.ini" \
    && test -f "${ANDROID_AVD_HOME}/pi_android.ini" \
    && command -v pi node python3 curl rg fd jq nc nmap ffuf openssl unzip

LABEL io.cyberagent.worker.base="cyberagent-dast-worker:release-20261112-224519" \
      io.cyberagent.worker.android.build="20261113" \
      io.cyberagent.worker.android.notes="google_apis x86_64 + ndk_translation (arm64 APK)"
