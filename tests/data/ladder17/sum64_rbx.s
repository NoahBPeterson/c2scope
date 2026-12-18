+0x0000  mov qword ptr [rsp + 8], rbx
+0x0005  xor ebx, ebx
+0x0007  lea r9d, [rbx + 1]
+0x000b  test edx, edx
+0x000d  jle +0x2b
+0x000f  mov r10d, edx
+0x0012  mov edx, dword ptr [rcx]
+0x0014  lea rcx, [rcx + 4]
+0x0018  mov eax, edx
+0x001a  imul eax, r8d
+0x001e  add ebx, eax
+0x0020  lea eax, [rdx + rbx]
+0x0023  xor r9d, eax
+0x0026  dec r10
+0x0029  jne +0x12
+0x002b  lea eax, [r9 + rbx]
+0x002f  mov rbx, qword ptr [rsp + 8]
+0x0034  mov dword ptr [rip], r9d
+0x003b  ret
