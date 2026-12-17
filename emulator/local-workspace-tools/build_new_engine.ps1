param([ValidateSet('new','legacy')][string]$Engine='new',[switch]$CorrectedNew)
$ErrorActionPreference='Stop'
$taskRoot=Join-Path $PSScriptRoot 'engine-comparison'
$kit=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\86box-ezra-local\deps\ucrt64')).Path.Replace('\','/')
$aux=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\StreetChaves_1.5A\reconstruccion_cpp\herramientas\w64devkit\bin')).Path.Replace('\','/')
$env:Path="$kit/bin;$aux;$env:Path"
$env:PKG_CONFIG_LIBDIR="$kit/lib/pkgconfig;$kit/share/pkgconfig"
$buildDir=Join-Path $taskRoot $(if ($Engine -eq 'legacy') {'build-legacy-fixed'} else {'build-new'})
$newDynarec=if ($Engine -eq 'legacy') {'OFF'} else {'ON'}
$extraOptions=@()
if ($CorrectedNew) {
 if ($Engine -ne 'new') { throw 'CorrectedNew requires the new engine' }
 $oldExe=Join-Path $taskRoot 'build-new\src\86Box.exe'
 $oldHash=(Get-FileHash -LiteralPath $oldExe -Algorithm SHA256).Hash
 if ($oldHash -ne 'F1284CEDC0E64B38533D9827F29053D0F09EE6864F91D3ECDFF3C7A1F0CFE8A1') { throw 'Unexpected archived comparison executable' }
 $extraOptions=@("-DCMAKE_RUNTIME_OUTPUT_DIRECTORY=$($taskRoot.Replace('\','/'))/fixed-new-umc")
}
& "$aux/cmake.exe" -S (Join-Path $taskRoot '86Box-6.0') -B $buildDir -G Ninja `
 "-DCMAKE_MAKE_PROGRAM=$aux/ninja.exe" "-DCMAKE_C_COMPILER=$kit/bin/gcc.exe" `
 "-DCMAKE_CXX_COMPILER=$kit/bin/g++.exe" "-DCMAKE_RC_COMPILER=$kit/bin/windres.exe" `
 "-DCMAKE_PREFIX_PATH=$kit" "-DPKG_CONFIG_EXECUTABLE=$kit/bin/pkgconf.exe" `
 -DCMAKE_BUILD_TYPE=Release -DSTATIC_BUILD=OFF -DOPENAL=ON -DRTMIDI=OFF `
 -DFLUIDSYNTH=OFF -DMUNT=OFF -DDISCORD=OFF -DDEBUGREGS486=ON "-DNEW_DYNAREC=$newDynarec" -DGDBSTUB=OFF @extraOptions
if ($LASTEXITCODE) {exit $LASTEXITCODE}
& "$aux/cmake.exe" --build $buildDir --parallel 4
if ($CorrectedNew -and (Get-FileHash -LiteralPath $oldExe -Algorithm SHA256).Hash -ne $oldHash) { throw 'Archived executable changed unexpectedly' }
exit $LASTEXITCODE
