-- إصلاح جداول Supabase الموجودة لتطابق ما يتوقعه التطبيق، دون حذف بياناتك.
-- الترتيب في Supabase SQL Editor:  ①  repair-schema.sql   ②  schema.sql   ③  fix-login.sql
-- آمن لإعادة التشغيل أكثر من مرة.

-- 1) إضافة الأعمدة الناقصة في الجداول الموجودة فقط
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT * FROM (VALUES
    ('users','display_name','TEXT'),
    ('users','role',$q$TEXT NOT NULL DEFAULT 'parent'$q$),
    ('users','active','BOOLEAN NOT NULL DEFAULT TRUE'),
    ('users','created_at','TIMESTAMPTZ NOT NULL DEFAULT now()'),
    ('students','name',$q$TEXT NOT NULL DEFAULT ''$q$),
    ('students','created_at','TIMESTAMPTZ NOT NULL DEFAULT now()'),
    ('settings','start_date','DATE NOT NULL DEFAULT current_date'),
    ('settings','end_date','DATE NOT NULL DEFAULT current_date'),
    ('settings','fajr_enabled','BOOLEAN NOT NULL DEFAULT TRUE'),
    ('records','fajr','TEXT'),('records','dhuhr','TEXT'),('records','asr','TEXT'),
    ('records','maghrib','TEXT'),('records','isha','TEXT'),
    ('records','athkar_morning','BOOLEAN'),('records','athkar_evening','BOOLEAN'),
    ('records','birr','TEXT'),
    ('records','note',$q$TEXT NOT NULL DEFAULT ''$q$),
    ('records','updated_by','INTEGER'),
    ('records','updated_at','TIMESTAMPTZ NOT NULL DEFAULT now()')
  ) v(t,c,def) LOOP
    IF to_regclass('public.'||r.t) IS NOT NULL THEN
      EXECUTE format('ALTER TABLE public.%I ADD COLUMN IF NOT EXISTS %I %s', r.t, r.c, r.def);
    END IF;
  END LOOP;

  -- 2) تنظيف بيانات users الحالية لتوافق القيود
  IF to_regclass('public.users') IS NOT NULL THEN
    UPDATE public.users SET display_name = username WHERE display_name IS NULL OR display_name = '';
    ALTER TABLE public.users ALTER COLUMN display_name SET NOT NULL;
    UPDATE public.users SET role = 'supervisor' WHERE role IN ('admin','manager','owner');
    UPDATE public.users SET role = 'parent' WHERE role NOT IN ('supervisor','parent');
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_role_check_app') THEN
      ALTER TABLE public.users ADD CONSTRAINT users_role_check_app CHECK (role IN ('supervisor','parent'));
    END IF;
  END IF;
END $$;

-- 3) جداول مؤقتة (جلسات ومحاولات دخول): أعد إنشاءها نظيفة. أقصى أثر: إعادة تسجيل الدخول.
DROP TABLE IF EXISTS public.sessions;
DROP TABLE IF EXISTS public.login_attempts;

-- 4) بعد تشغيل schema.sql شغّل هذا الفحص: يجب أن يرجع 0 صف (أي صف = عمود ما زال ناقصاً)
-- WITH expected(t,c) AS (VALUES
--  ('users','id'),('users','username'),('users','password_hash'),('users','role'),('users','display_name'),('users','active'),('users','created_at'),
--  ('students','id'),('students','name'),('students','created_at'),
--  ('parent_students','parent_id'),('parent_students','student_id'),
--  ('settings','id'),('settings','start_date'),('settings','end_date'),('settings','fajr_enabled'),('disabled_days','day'),
--  ('records','student_id'),('records','day'),('records','fajr'),('records','dhuhr'),('records','asr'),('records','maghrib'),('records','isha'),
--  ('records','athkar_morning'),('records','athkar_evening'),('records','birr'),('records','note'),('records','updated_by'),('records','updated_at'),
--  ('sessions','token_hash'),('sessions','user_id'),('sessions','expires_at'),
--  ('login_attempts','ip'),('login_attempts','count'),('login_attempts','reset_at'))
-- SELECT e.t, e.c AS missing_column FROM expected e
-- LEFT JOIN information_schema.columns i ON i.table_schema='public' AND i.table_name=e.t AND i.column_name=e.c
-- WHERE i.column_name IS NULL ORDER BY 1,2;

-- خيار بديل إن لم تكن لديك بيانات تريد الاحتفاظ بها: احذف كل شيء وابدأ نظيفاً ثم شغّل schema.sql
-- DROP TABLE IF EXISTS public.login_attempts, public.sessions, public.records, public.disabled_days,
--   public.settings, public.parent_students, public.students, public.users CASCADE;
