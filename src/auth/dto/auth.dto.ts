// src/auth/dto/auth.dto.ts
import { IsEmail, IsNotEmpty, MinLength } from 'class-validator';

export class AuthDto {
  @IsEmail({}, { message: 'รูปแบบอีเมลไม่ถูกต้อง' }) // คือแพทเทิร์นการตรวจสอบรูปแบบอีเมลไม่ถูกต้อง
  email: string;

  @IsNotEmpty() // รหัสผ่านห้ามเว้นว่าง
  @MinLength(8, { message: 'รหัสผ่านต้องยาวอย่างน้อย 8 ตัวอักษร' }) // รหัสผ่านต้องมีความยาวอย่างน้อย 8 ตัวอักษร
  password: string;
}
