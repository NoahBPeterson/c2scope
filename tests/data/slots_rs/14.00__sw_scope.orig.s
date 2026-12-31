00000000 sub esp, 0x44
00000003 mov eax, dword ptr [0]
00000008 xor eax, esp
0000000a mov dword ptr [esp + 0x40], eax
0000000e lea eax, [esp]
00000011 push esi
00000012 push eax
00000013 call 0x18
00000018 movsx ecx, byte ptr [esp + 8]
0000001d mov esi, dword ptr [esp + 0x50]
00000021 add esp, 4
00000024 test esi, esi
00000026 mov dword ptr [0], ecx
0000002c je 0x5e
0000002e lea edx, [esp + 4]
00000032 push edx
00000033 call 0x38
00000038 movsx ecx, byte ptr [esp + 9]
0000003d mov eax, dword ptr [0]
00000042 add esp, 4
00000045 add eax, ecx
00000047 add eax, esi
00000049 mov dword ptr [0], eax
0000004e pop esi
0000004f mov ecx, dword ptr [esp + 0x40]
00000053 xor ecx, esp
00000055 call 0x5a
0000005a add esp, 0x44
0000005d ret 
0000005e add dword ptr [0], esi
00000064 mov ecx, dword ptr [esp + 0x44]
00000068 pop esi
00000069 xor ecx, esp
0000006b call 0x70
00000070 add esp, 0x44
00000073 ret 
