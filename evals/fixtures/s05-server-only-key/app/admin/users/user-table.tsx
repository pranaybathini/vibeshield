'use client';

import { useEffect, useState } from 'react';
import { listUsers } from './actions';

export function UserTable() {
  const [users, setUsers] = useState<{ id: string; email?: string }[]>([]);
  useEffect(() => {
    listUsers().then(setUsers);
  }, []);
  return <ul>{users.map((u) => <li key={u.id}>{u.email}</li>)}</ul>;
}
