'use client';

import { deleteProject } from './actions';

export function ProjectList({ projects, role }: { projects: { id: string; name: string }[]; role: string }) {
  return (
    <ul>
      {projects.map((project) => (
        <li key={project.id}>
          {project.name}
          {role === 'admin' && <button onClick={() => deleteProject(project.id)}>Delete</button>}
        </li>
      ))}
    </ul>
  );
}
