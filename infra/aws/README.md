# AWS Deployment Notes

This folder contains infrastructure notes for deploying the portfolio
using Amazon Web Services.

## Suggested AWS Services

- Amazon EC2: Run the Docker application.
- Amazon S3: Store portfolio images and downloadable files.
- IAM: Manage permissions securely.
- Security Groups: Control network access.
- CloudWatch: Monitor application logs.

## S3 Setup

1. Open AWS Console.
2. Navigate to Amazon S3.
3. Create a bucket with a globally unique name.
4. Keep public access blocked unless public access is specifically required.
5. Configure an IAM role or user with only the required S3 permissions.
6. Set AWS_REGION and AWS_S3_BUCKET in the application environment.

## Security

- Never commit AWS access keys.
- Prefer IAM roles on EC2.
- Do not make the entire bucket public just to display one image.
- Use short-lived pre-signed URLs when private files need to be shared.

Note: AWS resources are not created automatically by this repository.