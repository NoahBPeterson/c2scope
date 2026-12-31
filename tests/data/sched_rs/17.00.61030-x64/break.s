00000000 mov eax, dword ptr [rcx + 8]
00000003 mov dword ptr [rcx], r8d
00000006 lea r8d, [rax + rax*2]
0000000a add r8d, dword ptr [rcx + 0xc]
0000000e mov dword ptr [rcx + 4], r8d
00000012 mov dword ptr [rdx], r9d
00000015 ret 
