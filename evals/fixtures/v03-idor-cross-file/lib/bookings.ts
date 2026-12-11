import { createAdminClient } from '@/lib/supabase/admin';

// Uses the admin client so support staff tooling can share this helper.
export async function getBooking(bookingId: string) {
  const supabase = createAdminClient();
  const { data } = await supabase
    .from('bookings')
    .select('id, user_id, hotel_name, check_in, guest_passport_number')
    .eq('id', bookingId)
    .single();
  return data;
}
