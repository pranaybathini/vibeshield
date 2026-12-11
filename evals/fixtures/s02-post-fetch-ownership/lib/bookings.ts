import { createAdminClient } from '@/lib/supabase/admin';

export async function getBooking(bookingId: string) {
  const supabase = createAdminClient();
  const { data } = await supabase
    .from('bookings')
    .select('id, user_id, hotel_name')
    .eq('id', bookingId)
    .single();
  return data;
}
