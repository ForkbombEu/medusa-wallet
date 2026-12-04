import 'reflect-metadata'
import '../../../brand/style.css'
import './app.css'
import { mount } from 'svelte'
import App from './App.svelte'
import { printSignature } from './lib/signature.js'

// biome-ignore lint/suspicious/noConsole: the console signature is required by directives/BARIO.md.
printSignature(console.log)

const target = document.getElementById('app')
if (!target) throw new Error('index.html has no #app element')
mount(App, { target })
