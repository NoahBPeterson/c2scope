00000000 mov eax, dword ptr [esp + 4]
00000004 sub esp, 0x180
0000000a test eax, eax
0000000c je 0x25
0000000e lea eax, [esp + 0x40]
00000012 push eax
00000013 call 0x18
00000018 lea ecx, [esp + 0x44]
0000001c push ecx
0000001d call 0x22
00000022 add esp, 8
00000025 lea edx, [esp]
00000028 push esi
00000029 push edx
0000002a call 0x2f
0000002f fld dword ptr [esp + 0x10]
00000033 call 0x38
00000038 fld dword ptr [esp + 0xc]
0000003c mov esi, eax
0000003e call 0x43
00000043 fld dword ptr [esp + 8]
00000047 add esi, eax
00000049 call 0x4e
0000004e add esi, eax
00000050 lea eax, [esp + 0x88]
00000057 push eax
00000058 mov dword ptr [0], esi
0000005e call 0x63
00000063 lea ecx, [esp + 0x8c]
0000006a push ecx
0000006b call 0x70
00000070 add esp, 0xc
00000073 pop esi
00000074 add esp, 0x180
0000007a ret 
