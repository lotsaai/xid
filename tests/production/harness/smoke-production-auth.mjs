#!/usr/bin/env node

import { refuseFixtureSuite, signInWithEmailOtp } from './production-auth.mjs'

export async function runProductionAuthSmoke() {
  refuseFixtureSuite('smoke-production-auth')
  await signInWithEmailOtp()
}
