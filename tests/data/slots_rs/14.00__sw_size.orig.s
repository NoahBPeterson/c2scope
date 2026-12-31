00000000 sub esp, 0x184
00000006 mov eax, dword ptr [0]
0000000b xor eax, esp
0000000d mov dword ptr [esp + 0x180], eax
00000014 cmp dword ptr [esp + 0x188], 0
0000001c je 0x35
0000001e lea eax, [esp + 0x40]
00000022 push eax
00000023 call 0x28
00000028 lea ecx, [esp + 0x44]
0000002c push ecx
0000002d call 0x32
00000032 add esp, 8
00000035 lea edx, [esp]
00000038 push esi
00000039 push edx
0000003a call 0x3f
0000003f fld dword ptr [esp + 0x10]
00000043 call 0x48
00000048 fld dword ptr [esp + 0xc]
0000004c mov esi, eax
0000004e call 0x53
00000053 fld dword ptr [esp + 8]
00000057 add esi, eax
00000059 call 0x5e
0000005e add esi, eax
00000060 lea eax, [esp + 0x88]
00000067 push eax
00000068 mov dword ptr [0], esi
0000006e call 0x73
00000073 lea ecx, [esp + 0x8c]
0000007a push ecx
0000007b call 0x80
00000080 mov ecx, dword ptr [esp + 0x190]
00000087 add esp, 0xc
0000008a pop esi
0000008b xor ecx, esp
0000008d call 0x92
00000092 add esp, 0x184
00000098 ret 
