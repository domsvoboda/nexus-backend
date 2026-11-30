/* Test-only external device capability: deterministic feature level 11. */
#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
static ULONG WINAPI release(ID3D11Device *device) { return 1; }
static ID3D11DeviceVtbl vtable = {.Release = release};
static ID3D11Device device = {&vtable};
__declspec(dllexport) HRESULT WINAPI D3D11CreateDevice(IDXGIAdapter *adapter, D3D_DRIVER_TYPE type, HMODULE software, UINT flags, const D3D_FEATURE_LEVEL *levels, UINT count, UINT version, ID3D11Device **out, D3D_FEATURE_LEVEL *level, ID3D11DeviceContext **context)
{
    if (out) *out = NULL;
    if (context) *context = NULL;
    if (GetEnvironmentVariableW(L"XODUS_TEST_D3D_FAILURE", NULL, 0)) return E_FAIL;
    if (out) *out = &device;
    if (level) *level = D3D_FEATURE_LEVEL_11_0;
    return S_OK;
}
