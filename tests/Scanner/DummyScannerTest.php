<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\Files_Antivirus\Tests\Scanner;

use OCA\Files_Antivirus\Item;
use OCA\Files_Antivirus\Scanner\DummyScanner;
use OCA\Files_Antivirus\Status;
use OCA\Files_Antivirus\StatusFactory;
use Test\TestCase;

class DummyScannerTest extends TestCase {
	private function getScanner(): DummyScanner {
		$statusFactory = $this->createMock(StatusFactory::class);
		$statusFactory->method('newStatus')
			->willReturnCallback(function () {
				$status = $this->createMock(Status::class);
				$value = null;
				$status->method('setNumericStatus')->willReturnCallback(function (int $v) use (&$value): void {
					$value = $v;
				});
				$status->method('getNumericStatus')->willReturnCallback(function () use (&$value): ?int {
					return $value;
				});
				return $status;
			});
		return new DummyScanner($statusFactory);
	}

	public function testReportsFilesAsUnchecked(): void {
		$scanner = $this->getScanner();
		$scanner->initScanner();
		$scanner->onAsyncData('content');

		$item = $this->createMock(Item::class);
		foreach ([$scanner->scan($item), $scanner->scanString('content'), $scanner->completeAsyncScan()] as $status) {
			self::assertSame(Status::SCANRESULT_UNCHECKED, $status->getNumericStatus());
		}
	}
}
