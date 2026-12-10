<?php

declare(strict_types=1);
/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\Files_Antivirus\Tests\AuditLog;

use OCA\Files_Antivirus\AuditLog\AuditEventFactory;
use OCA\Files_Antivirus\AuditLog\Operation;
use Test\TestCase;

class AuditEventFactoryTest extends TestCase {
	public function testNullParametersAreLoggedAsEmptyStrings(): void {
		$event = AuditEventFactory::create(Operation::InfectedFileDetected, 'Infected file %s of "%s" was found', ['fileId' => 42, 'ownerId' => null]);

		$this->assertSame(['fileId' => 42, 'ownerId' => ''], $event->getParameters());
		$this->assertTrue(AuditEvents::hasOperation($event, Operation::InfectedFileDetected->value));
	}
}
