00000000 sub esp, 8
00000003 mov eax, dword ptr [esp + 0x14]
00000007 mov ecx, dword ptr [esp + 0x18]
0000000b lea edx, [esp]
0000000f mov dword ptr [esp], eax
00000013 push edx
00000014 mov dword ptr [esp + 8], ecx
00000018 call 0x1d
0000001d mov eax, dword ptr [esp + 0x10]
00000021 mov edx, dword ptr [esp + 4]
00000025 mov ecx, dword ptr [eax]
00000027 mov eax, dword ptr [esp + 0x14]
0000002b mov dword ptr [ecx + eax*8], edx
0000002e mov edx, dword ptr [esp + 8]
00000032 mov dword ptr [ecx + eax*8 + 4], edx
00000036 lea eax, [esp + 4]
0000003a push eax
0000003b call 0x40
00000040 add esp, 0x10
00000043 ret 
