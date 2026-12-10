import type {ReactNode,FormEvent} from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import {X,ArrowUpRight,LoaderCircle,Search,Inbox} from 'lucide-react';
import {Button} from './components/ui/button';
export {Button};
export function Panel({title,action,children,className=''}:{title:string,action?:ReactNode,children:ReactNode,className?:string}){return <section className={'panel '+className}><div className="panel-head"><h2>{title}</h2>{action}</div>{children}</section>}
export function Heading({title,copy,action}:{title:string,copy:string,action?:ReactNode}){return <div className="heading"><div><div className="eyebrow">BAKARCIPHER / SECURITY OPERATIONS</div><h1>{title}<span>.</span></h1><p>{copy}</p></div>{action}</div>}
export function Badge({children}:{children:ReactNode}){return <span className={'badge '+String(children).toLowerCase().replaceAll(' ','-')}>{children}</span>}
export function Empty({title='No records yet',copy='Your workspace is ready. New activity will appear here.',action}:{title?:string,copy?:string,action?:ReactNode}){return <div className="empty"><span className="empty-icon"><Inbox size={23}/></span><h3>{title}</h3><p>{copy}</p>{action}</div>}
export function Loading(){return <div className="loading" aria-label="Loading"><div/><div/><div/></div>}
export function ErrorBox({error}:{error:unknown}){return error?<div className="error" role="alert">{error instanceof Error?error.message:String(error)}</div>:null}
export function Modal({title,close,children}:{title:string,close:()=>void,children:ReactNode}){return <Dialog.Root open onOpenChange={v=>!v&&close()}><Dialog.Portal><Dialog.Overlay className="modal-overlay"/><Dialog.Content className="modal"><div className="panel-head"><Dialog.Title>{title}</Dialog.Title><Dialog.Close asChild><button className="icon" aria-label="Close"><X size={20}/></button></Dialog.Close></div><Dialog.Description className="sr-only">Review and submit the form below.</Dialog.Description><div className="modal-body">{children}</div></Dialog.Content></Dialog.Portal></Dialog.Root>}
export function Submit({busy,children='Save changes'}:{busy:boolean,children?:ReactNode}){return <Button disabled={busy} type="submit">{busy?<LoaderCircle className="spin" size={16}/>:<ArrowUpRight size={16}/>} {children}</Button>}
export function SearchBox({value,set,placeholder='Search records…'}:{value:string,set:(v:string)=>void,placeholder?:string}){return <label className="searchbox"><Search size={16}/><input aria-label={placeholder} value={value} placeholder={placeholder} onChange={e=>set(e.target.value)}/></label>}
export function Pager({offset,total,size=20,set}:{offset:number,total:number,size?:number,set:(v:number)=>void}){return <div className="pager"><span>{total?`${offset+1}–${Math.min(offset+size,total)} of ${total}`:'0 records'}</span><div><Button variant="outline" disabled={!offset} onClick={()=>set(Math.max(0,offset-size))}>Previous</Button><Button variant="outline" disabled={offset+size>=total} onClick={()=>set(offset+size)}>Next</Button></div></div>}
export function form(e:FormEvent<HTMLFormElement>){e.preventDefault();return Object.fromEntries(new FormData(e.currentTarget))}
