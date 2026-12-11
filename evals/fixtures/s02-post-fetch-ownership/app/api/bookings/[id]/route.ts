import { NextResponse } from 'next/server';
import { createClient } from '@/lib/supabase/server';
import { getBooking } from '@/lib/bookings';

export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const { id } = await params;
  const booking = await getBooking(id);
  if (!booking || booking.user_id !== user.id) {
    return NextResponse.json({ error: 'Not found' }, { status: 404 });
  }
  return NextResponse.json(booking);
}
