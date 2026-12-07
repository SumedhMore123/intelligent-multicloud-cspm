import React from 'react';
export function Button({children,variant='primary',...props}) { return <button className={`btn btn-${variant}`} {...props}>{children}</button>; }
export function Badge({value}) { const tone=String(value||'unknown').toLowerCase(); return <span className={`badge badge-${tone}`}>{value||'Unknown'}</span>; }
export function Card({children,className=''}) { return <section className={`card ${className}`}>{children}</section>; }
export function EmptyState({title='Nothing to show yet',description='Connect to the backend or adjust filters to view persisted data.'}) { return <div className="state"><strong>{title}</strong><p>{description}</p></div>; }
export function ErrorState({message='This information is unavailable.'}) { return <div className="state state-error" role="alert"><strong>Unavailable</strong><p>{message}</p></div>; }
export function Skeleton(){return <div className="skeleton" aria-label="Loading"/>}
