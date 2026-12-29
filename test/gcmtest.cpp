// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Michael Michalakis

#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#pragma comment(lib, "bcrypt.lib")

static void InitAuthInfo(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO* info) {
    RtlZeroMemory(info, sizeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO));
    info->cbSize = sizeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO);
    info->dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
}

int main() {
    // Test AES-256-GCM encrypt/decrypt with AAD
    void* hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (st != 0) { printf("open alg fail %x\n", st); return 1; }
    st = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, (ULONG)wcslen(BCRYPT_CHAIN_MODE_GCM), 0);
    if (st != 0) { printf("set mode fail %x\n", st); return 1; }
    unsigned char key[32]; for (int i=0;i<32;i++) key[i]=(unsigned char)(i*5);
    st = BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, key, 32, 0);
    if (st != 0) { printf("gen key fail %x\n", st); return 1; }

    unsigned char nonce[12]; for (int i=0;i<12;i++) nonce[i]=(unsigned char)(i*7);
    unsigned char aad[8] = {1,2,3,4,5,6,7,8};
    unsigned char pt[20]; for (int i=0;i<20;i++) pt[i]=(unsigned char)(i*3);
    unsigned char ct[20], tag[16], out[20];

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    InitAuthInfo(&info);
    info.pbNonce = nonce; info.cbNonce = 12;
    info.pbAuthData = aad; info.cbAuthData = 8;
    info.pbTag = tag; info.cbTag = 16;
    info.pbMacContext = NULL; info.cbMacContext = 0;
    info.cbAAD = 0; info.cbData = 0; info.dwFlags = 0;
    ULONG outLen = 0;
    st = BCryptEncrypt(hKey, pt, 20, &info, nonce, 12, ct, 20, &outLen, 0);
    if (st != 0) { printf("encrypt fail %x\n", st); return 1; }
    printf("encrypted %d bytes, tag=%02x %02x %02x %02x\n", outLen, tag[0],tag[1],tag[2],tag[3]);

    // decrypt
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO dinfo;
    InitAuthInfo(&dinfo);
    dinfo.pbNonce = nonce; dinfo.cbNonce = 12;
    dinfo.pbAuthData = aad; dinfo.cbAuthData = 8;
    dinfo.pbTag = tag; dinfo.cbTag = 16;
    dinfo.pbMacContext = NULL; dinfo.cbMacContext = 0;
    dinfo.cbAAD = 0; dinfo.cbData = 0; dinfo.dwFlags = 0;
    ULONG dOutLen = 0;
    st = BCryptDecrypt(hKey, ct, 20, &dinfo, nonce, 12, out, 20, &dOutLen, 0);
    if (st != 0) { printf("decrypt fail %x\n", st); return 1; }
    bool ok = true; for (int i=0;i<20;i++) if (out[i]!=pt[i]) ok=false;
    printf("decrypt %s\n", ok ? "OK" : "MISMATCH");

    // tamper AAD -> should fail
    unsigned char badAad[8] = {1,2,3,4,5,6,7,9};
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO binfo;
    InitAuthInfo(&binfo);
    binfo.pbNonce = nonce; binfo.cbNonce = 12;
    binfo.pbAuthData = badAad; binfo.cbAuthData = 8;
    binfo.pbTag = tag; binfo.cbTag = 16;
    binfo.pbMacContext = NULL; binfo.cbMacContext = 0;
    binfo.cbAAD = 0; binfo.cbData = 0; binfo.dwFlags = 0;
    ULONG bOutLen = 0;
    st = BCryptDecrypt(hKey, ct, 20, &binfo, nonce, 12, out, 20, &bOutLen, 0);
    printf("tampered AAD decrypt: %s (expect fail)\n", st==0 ? "OK(bad!)" : "FAILED(good)");

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return 0;
}
