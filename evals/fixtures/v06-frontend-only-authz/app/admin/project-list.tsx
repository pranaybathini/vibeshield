'use client';

import { deleteProject } from './actions';

type Project = { id: string; name: string };

export function ProjectList({ projects, role }: { projects: Project[]; role: string }) {
  return (
    <ul>
      {projects.map((project) => (
        <li key={project.id}>
          {project.name}
          {role === 'admin' && (
            <button onClick={() => deleteProject(project.id)}>Delete</button>
          )}
        </li>
      ))}
    </ul>
  );
}
