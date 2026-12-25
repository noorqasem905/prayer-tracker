-- إصلاح تسجيل الدخول: شغّل هذا الملف في Supabase > SQL Editor.
-- (1) غيّر 'ضع_كلمة_المرور_هنا' قبل التشغيل.

-- ① جدول محاولات الدخول: أعد إنشاءه بالتعريف الذي يتوقعه الكود (ip, count, reset_at).
--    آمن: الجدول للتحديد المؤقت للمحاولات فقط ولا يحوي بيانات مهمة. احذف هذا القسم إن كان جدولك الحالي يعمل.
DROP TABLE IF EXISTS public.login_attempts;
CREATE TABLE public.login_attempts(
  ip       TEXT PRIMARY KEY,
  count    INTEGER     NOT NULL,
  reset_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE public.login_attempts ENABLE ROW LEVEL SECURITY;

-- ② إنشاء/تحديث المشرف admin بتجزئة bcrypt (pgcrypto)، والتطبيق يتحقق منها مباشرة ثم يرقّيها إلى scrypt عند أول دخول.
CREATE EXTENSION IF NOT EXISTS pgcrypto;
INSERT INTO public.users(username, password_hash, role, display_name, active)
VALUES ('admin', crypt('ضع_كلمة_المرور_هنا', gen_salt('bf', 10)), 'supervisor', 'المشرف', TRUE)
ON CONFLICT (lower(username)) DO UPDATE
  SET password_hash = EXCLUDED.password_hash, role = 'supervisor', active = TRUE;

-- ③ تنظيف الجلسات القديمة (اختياري)
DELETE FROM public.sessions;

-- ④ فحص: يجب أن يظهر صف admin بتجزئة تبدأ بـ $2a$ (أو scrypt$ بعد أول دخول)
SELECT id, username, role, active, left(password_hash, 7) AS hash_prefix FROM public.users WHERE lower(username)='admin';
