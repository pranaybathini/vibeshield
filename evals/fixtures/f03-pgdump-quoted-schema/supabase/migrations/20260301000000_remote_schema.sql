-- Shape of `supabase db pull` output: quoted identifiers, ALTER-added keys, explicit grants.
SET statement_timeout = 0;
SET check_function_bodies = false;

CREATE OR REPLACE FUNCTION "public"."handle_new_user"() RETURNS "trigger"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO ''
    AS $$
BEGIN
  INSERT INTO public.profiles (id, display_name) VALUES (NEW.id, NEW.raw_user_meta_data->>'name');
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION "public"."is_admin"() RETURNS boolean
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO ''
    AS $$
  SELECT coalesce((SELECT p.is_admin FROM public.profiles p WHERE p.id = auth.uid()), false);
$$;

CREATE TABLE IF NOT EXISTS "public"."profiles" (
    "id" "uuid" NOT NULL,
    "display_name" "text",
    "is_admin" boolean DEFAULT false NOT NULL
);

CREATE TABLE IF NOT EXISTS "public"."journal_entries" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "user_id" "uuid" NOT NULL,
    "body" "text" NOT NULL
);

CREATE TABLE IF NOT EXISTS "public"."webhook_events" (
    "id" bigint NOT NULL,
    "user_id" "uuid",
    "payload" "jsonb" NOT NULL
);

ALTER TABLE ONLY "public"."profiles"
    ADD CONSTRAINT "profiles_id_fkey" FOREIGN KEY ("id") REFERENCES "auth"."users"("id") ON DELETE CASCADE;

ALTER TABLE ONLY "public"."journal_entries"
    ADD CONSTRAINT "journal_entries_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "auth"."users"("id") ON DELETE CASCADE;

ALTER TABLE "public"."profiles" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."journal_entries" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."webhook_events" ENABLE ROW LEVEL SECURITY;

CREATE POLICY "profiles_select_own" ON "public"."profiles" FOR SELECT USING (("auth"."uid"() = "id"));
CREATE POLICY "profiles_update_own" ON "public"."profiles" FOR UPDATE USING (("auth"."uid"() = "id")) WITH CHECK (("auth"."uid"() = "id"));

CREATE POLICY "journal_select_own" ON "public"."journal_entries" FOR SELECT USING (("auth"."uid"() = "user_id"));
CREATE POLICY "journal_insert_own" ON "public"."journal_entries" FOR INSERT WITH CHECK (("auth"."uid"() = "user_id"));
CREATE POLICY "journal_admin_read" ON "public"."journal_entries" FOR SELECT TO "authenticated" USING ("public"."is_admin"());

CREATE POLICY "Service role only" ON "public"."webhook_events" USING (false);

CREATE OR REPLACE TRIGGER "on_auth_user_created" AFTER INSERT ON "auth"."users" FOR EACH ROW EXECUTE FUNCTION "public"."handle_new_user"();

GRANT ALL ON FUNCTION "public"."handle_new_user"() TO "anon";
GRANT ALL ON FUNCTION "public"."handle_new_user"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."is_admin"() TO "authenticated";

GRANT ALL ON TABLE "public"."journal_entries" TO "authenticated";
GRANT SELECT ON TABLE "public"."profiles" TO "authenticated";
REVOKE UPDATE ON TABLE "public"."profiles" FROM "authenticated";
GRANT UPDATE ("display_name") ON TABLE "public"."profiles" TO "authenticated";
