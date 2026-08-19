/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

import * as utils from '../lib/utils'
import * as security from '../lib/insecurity'
import { challenges } from '../data/datacache'
import * as challengeUtils from '../lib/challengeUtils'

export function servePublicFiles () {
  return ({ params, query }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    if (file && !file.includes('/') && !file.includes('\\')) {
      verify(file, res, next)
    } else {
      res.status(403)
      next(new Error('File names cannot contain forward slashes!'))
    }
  }

  function verify (file: string, res: Response, next: NextFunction) {
    if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
      const originalFile = file
      file = security.cutOffPoisonNullByte(file)

      if (file.includes('/') || file.includes('\\')) {
        res.status(403)
        next(new Error('Directory traversal is not allowed!'))
        return
      }

      const ftpPath = path.resolve('ftp')
      const resolvedPath = path.resolve('ftp/', file)
      const relative = path.relative(ftpPath, resolvedPath)

      if (relative.startsWith('..') || path.isAbsolute(relative)) {
        res.status(403)
        next(new Error('Directory traversal is not allowed!'))
        return
      }

      if (file !== originalFile) {
        const lowerFile = file.toLowerCase()
        const isAllowedChallengeFile = [
          'eastere.gg',
          'package.json.bak',
          'coupons_2013.md.bak',
          'suspicious_errors.yml',
          'encrypt.pyc'
        ].includes(lowerFile)

        if (!isAllowedChallengeFile && !endsWithAllowlistedFileType(file) && file !== 'incident-support.kdbx') {
          res.status(403)
          next(new Error('Only .md and .pdf files are allowed!'))
          return
        }
      }

      challengeUtils.solveIf(challenges.directoryListingChallenge, () => { return file.toLowerCase() === 'acquisitions.md' })
      verifySuccessfulPoisonNullByteExploit(file)

      res.sendFile(resolvedPath)
    } else {
      res.status(403)
      next(new Error('Only .md and .pdf files are allowed!'))
    }
  }

  function verifySuccessfulPoisonNullByteExploit (file: string) {
    challengeUtils.solveIf(challenges.easterEggLevelOneChallenge, () => { return file.toLowerCase() === 'eastere.gg' })
    challengeUtils.solveIf(challenges.forgottenDevBackupChallenge, () => { return file.toLowerCase() === 'package.json.bak' })
    challengeUtils.solveIf(challenges.forgottenBackupChallenge, () => { return file.toLowerCase() === 'coupons_2013.md.bak' })
    challengeUtils.solveIf(challenges.misplacedSignatureFileChallenge, () => { return file.toLowerCase() === 'suspicious_errors.yml' })

    challengeUtils.solveIf(challenges.nullByteChallenge, () => {
      return challenges.easterEggLevelOneChallenge.solved || challenges.forgottenDevBackupChallenge.solved || challenges.forgottenBackupChallenge.solved ||
        challenges.misplacedSignatureFileChallenge.solved || file.toLowerCase() === 'encrypt.pyc'
    })
  }

  function endsWithAllowlistedFileType (param: string) {
    return utils.endsWith(param, '.md') || utils.endsWith(param, '.pdf')
  }
}
