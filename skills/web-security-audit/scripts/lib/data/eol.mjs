// End-of-life and known-vulnerable version data for components whose version
// can be read from public responses. Deliberately small and conservative:
// only facts published by the vendor (see docs/methodology.md for sources).
//
// A banner is a claim, not proof. Distributions backport security fixes
// without changing the version string, so every match is reported as a
// *potential* risk that the site owner should confirm.

import { compareVersions } from '../util.mjs';

export const EOL_DATA_AS_OF = '2026-12-08';

// PHP: date security support ends, per branch (php.net/supported-versions.php, php.net/eol.php).
const PHP_BRANCHES = {
  '5.6': '2018-12-31', '7.0': '2019-01-10', '7.1': '2019-12-01', '7.2': '2020-11-30', '7.3': '2021-12-06',
  '7.4': '2022-11-28', '8.0': '2023-11-26', '8.1': '2025-12-31', '8.2': '2026-12-31', '8.3': '2027-12-31',
  '8.4': '2028-12-31', '8.5': '2029-12-31', '8.6': '2030-12-31',
};

// IIS version → Windows Server release it shipped with and that release's end of support (Microsoft Lifecycle).
const IIS_VERSIONS = {
  '5.0': ['Windows 2000', '2010-07-13'], '6.0': ['Windows Server 2003', '2015-07-14'],
  '7.0': ['Windows Server 2008', '2020-01-14'], '7.5': ['Windows Server 2008 R2', '2020-01-14'],
  '8.0': ['Windows Server 2012', '2023-10-10'], '8.5': ['Windows Server 2012 R2', '2023-10-10'],
};

const branch = (version) => String(version).split('.').slice(0, 2).join('.');
const lt = (a, b) => compareVersions(a, b) < 0;

/**
 * @returns {null | {kind: 'eol'|'vulnerable', since?: string, detail: string, fixedIn?: string, ref: string}}
 */
export function assessComponent(name, version, now = new Date()) {
  if (!version || !/^\d+(\.\d+)*$/.test(String(version))) return null;
  const key = String(name).toLowerCase().replace(/[^a-z0-9]+/g, '');
  const eolIfPast = (date, detail, ref) => (new Date(`${date}T23:59:59Z`) < now ? { kind: 'eol', since: date, detail, ref } : null);

  switch (key) {
    case 'php': {
      const b = branch(version);
      if (PHP_BRANCHES[b]) return eolIfPast(PHP_BRANCHES[b], `PHP ${b} no longer receives security fixes`, 'php-supported');
      if (lt(version, '5.6')) return { kind: 'eol', since: '2018-12-31', detail: `PHP ${b} no longer receives security fixes`, ref: 'php-supported' };
      return null;
    }
    case 'apache':
    case 'apachehttpserver':
      if (lt(version, '2.4')) return { kind: 'eol', since: '2017-07', detail: `Apache HTTP Server ${branch(version)} reached end of life (final release July 2017)`, ref: 'apache-httpd' };
      return null;
    case 'microsoftiis':
    case 'iis': {
      const entry = IIS_VERSIONS[branch(version)];
      return entry ? eolIfPast(entry[1], `IIS ${branch(version)} ships with ${entry[0]}, which is out of support`, 'ms-iis-lifecycle') : null;
    }
    case 'openssl':
      if (lt(version, '1.1.1')) return { kind: 'eol', since: '2019-12-31', detail: `OpenSSL ${branch(version)} is no longer supported upstream`, ref: 'openssl-policy' };
      if (lt(version, '3.0')) return eolIfPast('2023-09-11', 'OpenSSL 1.1.1 is no longer supported upstream', 'openssl-policy');
      return null;
    case 'drupal':
      if (lt(version, '8')) return eolIfPast('2025-01-05', 'Drupal 7 and earlier are end of life', 'drupal7-eol');
      return null;
    case 'wordpress':
      if (lt(version, '4.7')) return { kind: 'eol', since: '2025-07', detail: 'WordPress versions before 4.7 no longer receive security updates', ref: 'wordpress-supported' };
      return null;
    case 'jquery':
      if (lt(version, '3.5.0')) return { kind: 'vulnerable', fixedIn: '3.5.0', detail: 'jQuery before 3.5.0 is affected by known cross-site scripting issues (CVE-2020-11022, CVE-2020-11023); 1.x and 2.x are unsupported', ref: 'jquery-support' };
      return null;
    case 'jqueryui':
      if (lt(version, '1.13.0')) return { kind: 'vulnerable', fixedIn: '1.13.0', detail: 'jQuery UI before 1.13.0 is affected by known cross-site scripting issues (CVE-2021-41182, CVE-2021-41183, CVE-2021-41184)', ref: 'jqueryui-advisory' };
      return null;
    case 'angularjs':
      if (lt(version, '2')) return { kind: 'eol', since: '2022-01', detail: 'AngularJS (1.x) support ended in January 2022', ref: 'angularjs-eol' };
      return null;
    case 'bootstrap':
      if (lt(version, '4')) return { kind: 'eol', since: '2019-07-24', detail: 'Bootstrap 3 and earlier are end of life', ref: 'bootstrap-release' };
      if (lt(version, '5')) return eolIfPast('2023-01-01', 'Bootstrap 4 is end of life', 'bootstrap-release');
      return null;
    case 'vuejs':
    case 'vue':
      if (lt(version, '3')) return eolIfPast('2023-12-31', 'Vue 2 is end of life', 'vue2-eol');
      return null;
    default:
      return null;
  }
}
