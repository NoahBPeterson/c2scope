00000000 mov edx, dword ptr [esp + 4]
00000004 push esi
00000005 mov esi, dword ptr [ecx + edx*8 + 4]
00000009 lea eax, [ecx + edx*8 + 4]
0000000d push edi
0000000e mov edi, dword ptr [esp + 0x10]
00000012 push esi
00000013 push eax
00000014 mov dword ptr [ecx + edx*8], edi
00000017 call 0x1c
0000001c add esp, 8
0000001f pop edi
00000020 pop esi
00000021 ret 8
