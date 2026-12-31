00000000 push -1
00000002 push 0
00000007 mov eax, dword ptr fs:[0]
0000000d push eax
0000000e sub esp, 0x54
00000011 push esi
00000012 mov eax, dword ptr [0]
00000017 xor eax, esp
00000019 push eax
0000001a lea eax, [esp + 0x5c]
0000001e mov dword ptr fs:[0], eax
00000024 mov esi, dword ptr [esp + 0x6c]
00000028 push esi
00000029 call 0x2e
0000002e fstp dword ptr [esp + 0x70]
00000032 lea eax, [esi + 1]
00000035 push eax
00000036 call 0x3b
0000003b fstp dword ptr [esp + 0x10]
0000003f fld dword ptr [esp + 0x74]
00000043 fstp dword ptr [esp + 0x14]
00000047 fld dword ptr [esp + 0x10]
0000004b fstp dword ptr [esp + 0x18]
0000004f fldz 
00000051 fstp dword ptr [esp + 0x1c]
00000055 fld1 
00000057 fstp dword ptr [esp + 0x20]
0000005b lea ecx, [esp + 0x14]
0000005f push ecx
00000060 mov dword ptr [esp + 0x70], 0
00000068 call 0x6d
0000006d lea edx, [esi + 2]
00000070 push edx
00000071 call 0x76
00000076 fstp dword ptr [esp + 0x2c]
0000007a fld dword ptr [esp + 0x20]
0000007e lea eax, [esp + 0x2c]
00000082 fstp dword ptr [esp + 0x30]
00000086 push eax
00000087 fld dword ptr [esp + 0x28]
0000008b lea ecx, [esp + 0x50]
0000008f fstp dword ptr [esp + 0x38]
00000093 push ecx
00000094 fld dword ptr [0]
0000009a fstp dword ptr [esp + 0x40]
0000009e call 0xa3
000000a3 add esp, 0x18
000000a6 lea ecx, [esp + 0x1c]
000000aa mov byte ptr [esp + 0x64], 1
000000af call 0xb4
000000b4 lea edx, [esp + 0x3c]
000000b8 push edx
000000b9 call 0xbe
000000be add esi, 3
000000c1 push esi
000000c2 call 0xc7
000000c7 fstp dword ptr [esp + 0x34]
000000cb fld dword ptr [esp + 0x48]
000000cf lea eax, [esp + 0x34]
000000d3 fstp dword ptr [esp + 0x38]
000000d7 push eax
000000d8 fld dword ptr [0]
000000de lea ecx, [esp + 0x58]
000000e2 fstp dword ptr [esp + 0x40]
000000e6 push ecx
000000e7 fld dword ptr [0]
000000ed fstp dword ptr [esp + 0x48]
000000f1 call 0xf6
000000f6 add esp, 0x10
000000f9 lea ecx, [esp + 0x2c]
000000fd mov byte ptr [esp + 0x64], 2
00000102 call 0x107
00000107 lea edx, [esp + 0x4c]
0000010b push edx
0000010c call 0x111
00000111 add esp, 4
00000114 lea ecx, [esp + 0x4c]
00000118 mov byte ptr [esp + 0x64], 1
0000011d call 0x122
00000122 lea ecx, [esp + 0x3c]
00000126 mov byte ptr [esp + 0x64], 0
0000012b call 0x130
00000130 lea ecx, [esp + 0xc]
00000134 mov dword ptr [esp + 0x64], 0xffffffff
0000013c call 0x141
00000141 mov ecx, dword ptr [esp + 0x5c]
00000145 mov dword ptr fs:[0], ecx
0000014c pop ecx
0000014d pop esi
0000014e add esp, 0x60
00000151 ret 
00000000 lea ecx, [ebp - 0x5c]
00000003 jmp 8
00000008 lea ecx, [ebp - 0x2c]
0000000b jmp 0x10
00000010 lea ecx, [ebp - 0x1c]
00000013 jmp 0x18
00000018 mov edx, dword ptr [esp + 8]
0000001c lea eax, [edx - 0x58]
0000001f mov ecx, dword ptr [edx - 0x5c]
00000022 xor ecx, eax
00000024 call 0x29
00000029 mov eax, 0
0000002e jmp 0x33
