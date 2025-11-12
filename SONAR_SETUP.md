# SonarQube Pull Request Setup Guide

This guide will help you set up SonarQube pull request analysis for your repository.

## Prerequisites

1. **SonarQube Server or SonarCloud Account**
   - If using SonarCloud: Create account at https://sonarcloud.io
   - If using SonarQube Server: Ensure you have access to your organization's instance

## Setup Steps

### 1. GitHub Secrets Configuration

You need to add the following secrets to your GitHub repository:

1. Go to your repository: https://github.com/bryan-sopko/nversionapv
2. Navigate to **Settings** → **Secrets and variables** → **Actions**
3. Add these repository secrets:

   - **SONAR_TOKEN**: Your SonarQube authentication token
     - For SonarCloud: Generate at https://sonarcloud.io/account/security
     - For SonarQube Server: Generate in your SonarQube user settings

   - **SONAR_HOST_URL** (only if using SonarQube Server):
     - For SonarCloud: Not needed (defaults to https://sonarcloud.io)
     - For SonarQube Server: Your server URL (e.g., https://sonar.company.com)

### 2. SonarQube Project Configuration

#### For SonarCloud:
1. Go to https://sonarcloud.io
2. Click **+** → **Analyze new project**
3. Import your GitHub repository
4. Note the project key (should match what's in sonar-project.properties)

#### For SonarQube Server:
1. Create a new project in your SonarQube instance
2. Use project key: `nreport` (as configured in sonar-project.properties)

### 3. Pull Request Decoration

#### For SonarCloud:
1. In your SonarCloud project settings
2. Go to **Administration** → **General Settings** → **Pull Requests**
3. Enable pull request decoration
4. Configure GitHub integration if not already done

#### For SonarQube Server:
1. Ensure your SonarQube server has the GitHub plugin installed
2. Configure the GitHub integration in Administration settings
3. Set up pull request decoration in your project settings

### 4. Branch Protection Rules (Recommended)

1. In your GitHub repository settings
2. Go to **Settings** → **Branches**
3. Add a branch protection rule for `main`:
   - Require status checks to pass before merging
   - Add "SonarQube Analysis" as a required status check

## Testing the Setup

1. **Create a test branch:**
   ```bash
   git checkout -b test-sonar-setup
   git push origin test-sonar-setup
   ```

2. **Create a pull request** from this branch to main

3. **Check that:**
   - GitHub Actions workflow runs automatically
   - SonarQube analysis completes successfully
   - Pull request shows SonarQube quality gate status
   - Code coverage and quality metrics are reported

## Workflow Features

The GitHub Actions workflow will:
- ✅ Run on every pull request and push to main
- ✅ Install Node.js dependencies
- ✅ Execute Jest tests with coverage
- ✅ Send results to SonarQube for analysis
- ✅ Report quality gate status back to GitHub

## Troubleshooting

### Common Issues:

1. **Missing SONAR_TOKEN**: Ensure the secret is properly set in GitHub
2. **Project not found**: Verify the project key matches between sonar-project.properties and SonarQube
3. **Coverage not showing**: Make sure Jest generates lcov.info in the coverage directory
4. **Workflow fails**: Check the Actions tab for detailed error logs

### Getting Help:

- Check GitHub Actions logs for detailed error messages
- Verify SonarQube project settings
- Ensure all required secrets are configured

## Next Steps

After setup is complete:
1. All new pull requests will automatically be analyzed
2. Quality gate status will be reported on GitHub
3. Code coverage and quality metrics will be tracked
4. You can set up quality gate conditions in SonarQube to enforce standards