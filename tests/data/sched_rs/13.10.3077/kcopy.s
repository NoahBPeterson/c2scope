00000000 sub esp, 8
00000003 mov eax, dword ptr [esp + 0x14]
00000007 mov ecx, dword ptr [esp + 0x18]
0000000b lea edx, [esp]
0000000e push edx
0000000f mov dword ptr [esp + 4], eax
00000013 mov dword ptr [esp + 8], ecx
00000017 call 0x1c
0000001c mov eax, dword ptr [esp + 0x10]
00000020 mov ecx, dword ptr [eax]
00000022 mov edx, dword ptr [esp + 4]
00000026 mov eax, dword ptr [esp + 0x14]
0000002a mov dword ptr [ecx + eax*8], edx
0000002d mov edx, dword ptr [esp + 8]
00000031 mov dword ptr [ecx + eax*8 + 4], edx
00000035 lea eax, [esp + 4]
00000039 push eax
0000003a call 0x3f
0000003f add esp, 0x10
00000042 ret 
