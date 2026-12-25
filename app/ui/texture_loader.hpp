#pragma once

#include <windows.h>
#include <d3d11.h>

namespace regix::ui {

struct DxTexture {
    ID3D11ShaderResourceView* srv = nullptr;
    int width = 0;
    int height = 0;

    void release() noexcept {
        if (srv) {
            srv->Release();
            srv = nullptr;
        }
        width = 0;
        height = 0;
    }
};

// Loads PNG/JPEG/ICO from Win32 RCDATA resource (portable single-.exe embedding!) into DX11 SRV via native WIC.
bool LoadTextureFromResource(ID3D11Device* device, HMODULE hModule, int resourceId, DxTexture& outTex);
// Fallback loader from file path (useful in tests/dev).
bool LoadTextureFromFile(ID3D11Device* device, const wchar_t* filePath, DxTexture& outTex);

} // namespace regix::ui
