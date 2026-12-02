# escape=`
ARG SERVERCORE_BASE
FROM ${SERVERCORE_BASE}
ARG SERVERCORE_BASE
ARG SDK_COMPONENT
ARG LAYOUT_MANIFEST_SHA256
USER ContainerAdministrator
SHELL ["C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-Command"]
WORKDIR C:\msvc-worker
COPY provision.ps1 toolchain.ps1 ProjectInput.cs worker.ps1 C:/msvc-worker/
COPY layout.manifest.json C:/msvc-worker/
COPY layout/ C:/layout/
RUN C:\msvc-worker\provision.ps1
WORKDIR C:\work
USER ContainerUser
ENTRYPOINT ["C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File","C:\\msvc-worker\\worker.ps1"]
